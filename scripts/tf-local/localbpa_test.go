package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/toolrun"
	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/toolrun/tooltest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// v1.0.0 で削除: #141

func bpaDescribe(acct, region, mode, state string) string {
	return `{"VpcBlockPublicAccessOptions":{"AwsAccountId":"` + acct + `","AwsRegion":"` + region +
		`","State":"` + state + `","InternetGatewayBlockMode":"` + mode + `","ManagedBy":"account"}}`
}

// bpaShow は、region ごとの VPC BPA を module の入れ子の下に持つ `terraform show -json` の state。
func bpaShow(t *testing.T, values map[string]map[string]any) string {
	t.Helper()
	var resources []map[string]any
	for addr, v := range values {
		resources = append(resources, map[string]any{"address": addr, "values": v})
	}
	raw, err := json.Marshal(map[string]any{"values": map[string]any{"root_module": map[string]any{
		"resources":     []any{map[string]any{"address": "aws_x.this", "values": map[string]any{"id": "x"}}},
		"child_modules": []any{map[string]any{"child_modules": []any{map[string]any{"resources": resources}}}},
	}}})
	require.NoError(t, err)
	return string(raw)
}

func bpaValues(region, id, mode string) map[string]any {
	return map[string]any{"id": id, "region": region, "aws_region": id, "internet_gateway_block_mode": mode}
}

// newBPAFlow は、admin の workload root を取り込み直す入口の偽の道具。既定の応答は、us-east-1 と us-west-2 が宣言の
// mode で update-complete、state には us-east-1 だけが在り、取り込んだ後の state は2つとも region と mode を持つ。
func newBPAFlow(t *testing.T, knobs map[string]string) *flow {
	t.Helper()
	k := map[string]string{
		stepBPADescribe + ".1.out": bpaDescribe(account, "us-east-1", bpaMode, bpaComplete),
		stepBPADescribe + ".2.out": bpaDescribe(account, "us-west-2", bpaMode, bpaComplete),
		stepBPAStateList + ".out":  "aws_x.this\n" + bpaAddress("us-east-1") + "\n",
		stepBPAShow + ".out": bpaShow(t, map[string]map[string]any{
			bpaAddress("us-east-1"): bpaValues("us-east-1", "us-east-1", bpaMode),
			bpaAddress("us-west-2"): bpaValues("us-west-2", "us-west-2", bpaMode),
		}),
	}
	for name, v := range knobs {
		k[name] = v
	}
	f := newLocalFlow(t, k)
	f.state = filepath.Join(filepath.Dir(f.state), "bpa-admin.json")
	return f
}

// bpaPrepare は、local.mk の local-bpa-reimport-<env> の、取り込み直す前の段を同じ順で起動する。
func (f *flow) bpaPrepare() error {
	steps := [][]string{
		{"ci-prepare", "-mode", ciModeLocal, "-project", "tabp", "-env", "admin", "-root", "workload",
			"-profile", "tabp-admin-breakglass", "-base", f.base, "-header", f.header, "-state", f.state},
		{"local-tree", "-state", f.state},
		{"ci-init", "-state", f.state},
	}
	for _, s := range steps {
		if err := f.step(s[0], s[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// bpaReimport は、bpaPrepare の後の段を同じ順で起動し、落ちた段で止まる。
func (f *flow) bpaReimport(regions string) error {
	if err := f.step("local-bpa-check", "-state", f.state, "-regions", regions); err != nil {
		return err
	}
	if err := f.step("local-bpa-import", "-state", f.state); err != nil {
		return err
	}
	return f.step("local-bpa-show", "-state", f.state)
}

func (f *flow) callsOf(step string) []string {
	var lines []string
	for l := range strings.Lines(f.calls()) {
		if strings.HasPrefix(l, step+" ") {
			lines = append(lines, strings.TrimSuffix(l, "\n"))
		}
	}
	return lines
}

func Test_bpaRegions(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("カンマでつないだ region を順に返す", func(t *testing.T) {
			t.Parallel()
			regions, err := bpaRegions("us-west-2,us-east-1")
			require.NoError(t, err)
			assert.Equal(t, []string{"us-west-2", "us-east-1"}, regions)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, raw := range map[string]string{
			"空":         "",
			"空白だけ":      " ",
			"形の誤り":      "us-east-1,US-WEST-2",
			"空の要素":      "us-east-1,",
			"空白を含む":     "us-east-1, us-west-2",
			"重複":        "us-east-1,us-east-1",
			"引用符を含む":    "us-east-1'",
			"option の形": "-us-east-1",
		} {
			t.Run(name+"は errBPARegions で、終了コード 2", func(t *testing.T) {
				t.Parallel()
				_, err := bpaRegions(raw)
				require.ErrorIs(t, err, errBPARegions)
				assert.Equal(t, 2, exitCode(err))
			})
		}
	})
}

func Test_bpaAddress(t *testing.T) {
	t.Parallel()

	t.Run("region を key にした address を組む", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, `module.account_baseline.module.regional_controls.aws_vpc_block_public_access_options.this["us-east-1"]`, bpaAddress("us-east-1"))
	})

	t.Run("address の module と resource の名前が、env の root と account-baseline の宣言と一致する", func(t *testing.T) {
		t.Parallel()
		require.NotEmpty(t, bpaEnvs)
		for _, env := range bpaEnvs {
			tf, err := os.ReadFile(filepath.Join("..", "..", "env", env, "main.tf"))
			require.NoError(t, err)
			assert.Regexp(t, `(?m)^module "account_baseline" \{\n\s+source\s+= "\.\./\.\./usecases/account-baseline"`, string(tf), env)
		}
		uc, err := os.ReadFile(filepath.Join("..", "..", "usecases", "account-baseline", "main.tf"))
		require.NoError(t, err)
		assert.Regexp(t, `(?m)^module "regional_controls" \{\n\s+source\s+= "\./internal/regional-controls"`, string(uc))
		rc, err := os.ReadFile(filepath.Join("..", "..", "usecases", "account-baseline", "internal", "regional-controls", "main.tf"))
		require.NoError(t, err)
		assert.Regexp(t, `(?m)^resource "aws_vpc_block_public_access_options" "this" \{\n\s+for_each\s+= var\.regions\n\n\s+region\s+= each\.key\n`, string(rc))
		assert.Regexp(t, regexp.MustCompile(`internet_gateway_block_mode = "`+bpaMode+`"`), string(rc))
	})
}

func Test_bpaReady(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("アカウントと region が合い、宣言の mode で update-complete なら通す", func(t *testing.T) {
			t.Parallel()
			require.NoError(t, bpaReady([]byte(bpaDescribe(account, "us-east-1", bpaMode, bpaComplete)), account, "us-east-1"))
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, c := range map[string]struct {
			raw  string
			want error
			code int
		}{
			"反映の途中":         {bpaDescribe(account, "us-east-1", bpaMode, "update-in-progress"), errBPANotReady, 1},
			"default-state": {bpaDescribe(account, "us-east-1", "off", "default-state"), errBPANotReady, 1},
			"mode が違う":      {bpaDescribe(account, "us-east-1", "block-ingress", bpaComplete), errBPANotReady, 1},
			"別の region の応答": {bpaDescribe(account, "us-west-2", bpaMode, bpaComplete), errBPAAWS, 2},
			"別のアカウントの応答":    {bpaDescribe("111111111111", "us-east-1", bpaMode, bpaComplete), errBPAAWS, 2},
			"JSON でない":      {"not json", errBPAAWS, 2},
			"options が無い":   {`{}`, errBPAAWS, 2},
			"空":             {"", errBPAAWS, 2},
		} {
			t.Run(name+"なら止める", func(t *testing.T) {
				t.Parallel()
				err := bpaReady([]byte(c.raw), account, "us-east-1")
				require.ErrorIs(t, err, c.want)
				assert.Equal(t, c.code, exitCode(err))
			})
		}
	})
}

func Test_bpaCLIArgs(t *testing.T) {
	t.Parallel()

	t.Run("値を単引用符で囲み、空白でつなぐ", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, `'a["x"]' 'x@x'`, bpaCLIArgs(`a["x"]`, "x@x"))
	})
}

func Test_bpaTerraform(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("root で state の profile と region、足した環境で起動し、stdout を返す", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, nil)
			require.NoError(t, f.bpaPrepare())
			s := f.localState()
			out, err := bpaTerraform(f.d, s, stepBPAStateRm, "TF_CLI_ARGS_state_rm='a'")
			require.NoError(t, err)
			assert.Empty(t, out)
			calls := f.callsOf(stepBPAStateRm)
			require.Len(t, calls, 1)
			require.NotEmpty(t, s.Region)
			assert.Contains(t, calls[0], stepBPAStateRm+" "+filepath.Base(s.Dir)+" profile=tabp-admin-breakglass region="+s.Region+" ")
			assert.Contains(t, calls[0], " rm='a' ")
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("非ゼロで終われば errBPATerraform で、終了コード 2", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, map[string]string{stepBPAStateList + ".rc": "1"})
			require.NoError(t, f.bpaPrepare())
			_, err := bpaTerraform(f.d, f.localState(), stepBPAStateList)
			require.ErrorIs(t, err, errBPATerraform)
			assert.Equal(t, 2, exitCode(err))
		})

		t.Run("起動できなければ ErrTool", func(t *testing.T) {
			t.Parallel()
			_, err := bpaTerraform(deps{tool: tooltest.Missing, stderr: &bytes.Buffer{}}, ciState{Dir: t.TempDir()}, stepBPAStateList)
			require.ErrorIs(t, err, toolrun.ErrTool)
		})
	})
}

func Test_bpaShowValues(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("入れ子の module の resource まで address ごとに返す", func(t *testing.T) {
			t.Parallel()
			values, err := bpaShowValues([]byte(bpaShow(t, map[string]map[string]any{bpaAddress("us-east-1"): bpaValues("us-east-1", "us-east-1", bpaMode)})))
			require.NoError(t, err)
			assert.Equal(t, bpaShown{Values: bpaValues("us-east-1", "us-east-1", bpaMode)}, values[bpaAddress("us-east-1")])
			assert.Equal(t, bpaShown{Values: map[string]any{"id": "x"}}, values["aws_x.this"])
		})

		t.Run("tainted を読む", func(t *testing.T) {
			t.Parallel()
			values, err := bpaShowValues([]byte(`{"values":{"root_module":{"resources":[{"address":"a.b","tainted":true,"values":{}}]}}}`))
			require.NoError(t, err)
			assert.True(t, values["a.b"].Tainted)
		})

		t.Run("resource の無い state は空で返す", func(t *testing.T) {
			t.Parallel()
			values, err := bpaShowValues([]byte(`{"values":{"root_module":{}}}`))
			require.NoError(t, err)
			assert.Empty(t, values)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, raw := range map[string]string{
			"JSON でない":     "x",
			"values が無い":   `{"format_version":"1.0"}`,
			"module の形が違う": `{"values":{"root_module":{"resources":"x"}}}`,
			"入れ子の形が違う":     `{"values":{"root_module":{"child_modules":[{"resources":1}]}}}`,
		} {
			t.Run(name+"なら errBPAState", func(t *testing.T) {
				t.Parallel()
				_, err := bpaShowValues([]byte(raw))
				require.ErrorIs(t, err, errBPAShow)
				assert.Equal(t, 2, exitCode(err))
			})
		}
	})
}

func Test_localBPACheckStep(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("region ごとに、その region と state の profile で読み、region を残す", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, nil)
			require.NoError(t, f.bpaPrepare())
			require.NoError(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1,us-west-2"))
			calls := f.callsOf(stepBPADescribe)
			require.Len(t, calls, 2)
			assert.Contains(t, calls[0], "profile=tabp-admin-breakglass region=us-east-1 ")
			assert.Contains(t, calls[1], "profile=tabp-admin-breakglass region=us-west-2 ")
			s := f.localState()
			assert.Equal(t, []string{"us-east-1", "us-west-2"}, s.BPARegions)
			assert.Contains(t, s.Done, stageBPACheck)
			assert.Contains(t, f.stdout.String(), "us-west-2: "+bpaMode+"・"+bpaComplete+"\n")
		})

		t.Run("やり直すと、前の試みの取り込みの印を外す", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, map[string]string{stepBPADescribe + ".3.out": bpaDescribe(account, "us-east-1", bpaMode, bpaComplete)})
			require.NoError(t, f.bpaPrepare())
			require.NoError(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1,us-west-2"))
			require.NoError(t, f.step("local-bpa-import", "-state", f.state))
			require.NoError(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1"))
			s := f.localState()
			assert.NotContains(t, s.Done, stageBPAImport)
			assert.Equal(t, []string{"us-east-1"}, s.BPARegions)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("1つでも反映が終わっていなければ、region を残さずに止まり、state に触らない", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, map[string]string{stepBPADescribe + ".2.out": bpaDescribe(account, "us-west-2", bpaMode, "update-in-progress")})
			require.NoError(t, f.bpaPrepare())
			err := f.bpaReimport("us-east-1,us-west-2")
			require.ErrorIs(t, err, errBPANotReady)
			assert.Equal(t, 1, exitCode(err))
			s := f.localState()
			assert.Empty(t, s.BPARegions)
			assert.NotContains(t, s.Done, stageBPACheck)
			assert.Empty(t, f.callsOf(stepBPAStateRm))
			assert.Empty(t, f.callsOf(stepBPAImport))
		})

		t.Run("前の試みで残した region と印は、失敗したやり直しで外れる", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, map[string]string{stepBPADescribe + ".3.out": bpaDescribe(account, "us-east-1", "off", "default-state")})
			require.NoError(t, f.bpaPrepare())
			require.NoError(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1,us-west-2"))
			require.ErrorIs(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1"), errBPANotReady)
			s := f.localState()
			assert.Empty(t, s.BPARegions)
			assert.NotContains(t, s.Done, stageBPACheck)
			require.ErrorIs(t, f.step("local-bpa-import", "-state", f.state), errLocalNotReady)
		})

		t.Run("aws が落ちれば errBPAAWS で、終了コード 2", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, map[string]string{stepBPADescribe + ".rc": "255"})
			require.NoError(t, f.bpaPrepare())
			err := f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1")
			require.ErrorIs(t, err, errBPAAWS)
			assert.Equal(t, 2, exitCode(err))
		})

		t.Run("REGIONS の形が誤っていれば、aws を起動しない", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, nil)
			require.NoError(t, f.bpaPrepare())
			require.ErrorIs(t, f.step("local-bpa-check", "-state", f.state, "-regions", ""), errBPARegions)
			assert.Empty(t, f.callsOf(stepBPADescribe))
		})

		t.Run("init が終わっていなければ errLocalNotReady", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, nil)
			require.NoError(t, f.step("ci-prepare", "-mode", ciModeLocal, "-project", "tabp", "-env", "admin", "-root", "workload",
				"-profile", "tabp-admin-breakglass", "-base", f.base, "-header", f.header, "-state", f.state))
			require.NoError(t, f.step("local-tree", "-state", f.state))
			require.ErrorIs(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1"), errLocalNotReady)
			assert.Empty(t, f.callsOf(stepBPADescribe))
		})

		t.Run("作業ツリーの確認が終わっていなければ errLocalNotReady", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, nil)
			require.NoError(t, f.bpaPrepare())
			f.editState(func(s *ciState) { s.Done = []string{stagePrepare, stageInit} })
			require.ErrorIs(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1"), errLocalNotReady)
		})

		t.Run("手元の入口の state でなければ errLocalNotReady", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, nil)
			require.NoError(t, f.bpaPrepare())
			f.editState(func(s *ciState) { s.Mode = ciModeApply })
			require.ErrorIs(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1"), errLocalNotReady)
		})

		t.Run("-state が無ければ errUsage", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, nil)
			require.ErrorIs(t, f.step("local-bpa-check", "-regions", "us-east-1"), errUsage)
		})
	})
}

func Test_localBPAImportStep(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("state に在る region は外してから、どの region も <region>@<region> で import する", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, nil)
			require.NoError(t, f.bpaPrepare())
			require.NoError(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1,us-west-2"))
			require.NoError(t, f.step("local-bpa-import", "-state", f.state))
			rm := f.callsOf(stepBPAStateRm)
			require.Len(t, rm, 1)
			assert.Contains(t, rm[0], " rm='"+bpaAddress("us-east-1")+"' ")
			imports := f.callsOf(stepBPAImport)
			require.Len(t, imports, 2)
			assert.True(t, strings.HasSuffix(imports[0], " import=-input=false -no-color '"+bpaAddress("us-east-1")+"' 'us-east-1@us-east-1'"), imports[0])
			assert.True(t, strings.HasSuffix(imports[1], " import=-input=false -no-color '"+bpaAddress("us-west-2")+"' 'us-west-2@us-west-2'"), imports[1])
			assert.Contains(t, imports[0], "profile=tabp-admin-breakglass ")
			assert.Contains(t, f.localState().Done, stageBPAImport)
		})

		t.Run("外す前と import の順に起動する", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, nil)
			require.NoError(t, f.bpaPrepare())
			require.NoError(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1"))
			require.NoError(t, f.step("local-bpa-import", "-state", f.state))
			var order []string
			for l := range strings.Lines(f.calls()) {
				step, _, _ := strings.Cut(l, " ")
				if strings.HasPrefix(step, "terraform-") {
					order = append(order, step)
				}
			}
			assert.Equal(t, []string{stepBPAStateList, stepBPAStateRm, stepBPAImport}, order)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		t.Run("import が落ちれば止まり、印を残さない。やり直すと state に無い region は import だけをする", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, map[string]string{stepBPAImport + ".rc": "1"})
			require.NoError(t, f.bpaPrepare())
			require.NoError(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1"))
			err := f.step("local-bpa-import", "-state", f.state)
			require.ErrorIs(t, err, errBPATerraform)
			assert.NotContains(t, f.localState().Done, stageBPAImport)
			require.NoError(t, os.Remove(filepath.Join(f.k, stepBPAImport+".rc")))
			require.NoError(t, os.WriteFile(filepath.Join(f.k, stepBPAStateList+".2.out"), []byte("aws_x.this\n"), 0o600))
			require.NoError(t, f.step("local-bpa-import", "-state", f.state))
			assert.Len(t, f.callsOf(stepBPAStateRm), 1)
			assert.Len(t, f.callsOf(stepBPAImport), 2)
		})

		t.Run("取り込み済みでやり直した import が落ちれば、印を外し、show は terraform を起動しない", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, nil)
			require.NoError(t, f.bpaPrepare())
			require.NoError(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1"))
			require.NoError(t, f.step("local-bpa-import", "-state", f.state))
			require.Contains(t, f.localState().Done, stageBPAImport)
			require.NoError(t, os.WriteFile(filepath.Join(f.k, stepBPAImport+".rc"), []byte("1"), 0o600))
			require.ErrorIs(t, f.step("local-bpa-import", "-state", f.state), errBPATerraform)
			assert.NotContains(t, f.localState().Done, stageBPAImport)
			require.ErrorIs(t, f.step("local-bpa-show", "-state", f.state), errLocalNotReady)
			assert.Empty(t, f.callsOf(stepBPAShow))
		})

		t.Run("state list が落ちれば、外さずに止まる", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, map[string]string{stepBPAStateList + ".rc": "1"})
			require.NoError(t, f.bpaPrepare())
			require.NoError(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1"))
			require.ErrorIs(t, f.step("local-bpa-import", "-state", f.state), errBPATerraform)
			assert.Empty(t, f.callsOf(stepBPAStateRm))
			assert.Empty(t, f.callsOf(stepBPAImport))
		})

		t.Run("state rm が落ちれば、import せずに止まる", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, map[string]string{stepBPAStateRm + ".rc": "1"})
			require.NoError(t, f.bpaPrepare())
			require.NoError(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1"))
			require.ErrorIs(t, f.step("local-bpa-import", "-state", f.state), errBPATerraform)
			assert.Empty(t, f.callsOf(stepBPAImport))
		})

		t.Run("local-bpa-check が終わっていなければ、terraform を起動しない", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, nil)
			require.NoError(t, f.bpaPrepare())
			require.ErrorIs(t, f.step("local-bpa-import", "-state", f.state), errLocalNotReady)
			assert.Empty(t, f.callsOf(stepBPAStateList))
		})

		t.Run("region が残っていなければ errLocalNotReady", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, nil)
			require.NoError(t, f.bpaPrepare())
			require.NoError(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1"))
			f.editState(func(s *ciState) { s.BPARegions = nil })
			require.ErrorIs(t, f.step("local-bpa-import", "-state", f.state), errLocalNotReady)
			assert.Empty(t, f.callsOf(stepBPAStateList))
		})
	})
}

func Test_localBPAShowStep(t *testing.T) {
	t.Parallel()

	t.Run("正常系", func(t *testing.T) {
		t.Parallel()

		t.Run("取り込んだ region の id・region・mode を確かめ、apply の前の確認の手順を指す", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, nil)
			require.NoError(t, f.bpaPrepare())
			require.NoError(t, f.bpaReimport("us-east-1,us-west-2"))
			assert.Contains(t, f.stdout.String(), "us-west-2: id・region us-west-2、mode "+bpaMode+"\n")
			assert.Contains(t, f.stdout.String(), "docs/setup/account-baseline.md 3.3 の手順3")
			assert.NotContains(t, f.stdout.String(), "local-plan-")
			assert.Len(t, f.callsOf(stepBPAShow), 1)
		})
	})

	t.Run("異常系", func(t *testing.T) {
		t.Parallel()

		for name, v := range map[string]map[string]any{
			"region が provider の既定のまま": bpaValues("ap-northeast-1", "us-west-2", bpaMode),
			"id が違う":                   bpaValues("us-west-2", "ap-northeast-1", bpaMode),
			"mode が違う":                 bpaValues("us-west-2", "us-west-2", "off"),
			"aws_region が違う":           {"id": "us-west-2", "region": "us-west-2", "aws_region": "ap-northeast-1", "internet_gateway_block_mode": bpaMode},
			"値が欠けている":                  {},
		} {
			t.Run(name+"なら errBPAState で、終了コード 1", func(t *testing.T) {
				t.Parallel()
				f := newBPAFlow(t, map[string]string{stepBPAShow + ".out": bpaShow(t, map[string]map[string]any{
					bpaAddress("us-east-1"): bpaValues("us-east-1", "us-east-1", bpaMode),
					bpaAddress("us-west-2"): v,
				})})
				require.NoError(t, f.bpaPrepare())
				err := f.bpaReimport("us-east-1,us-west-2")
				require.ErrorIs(t, err, errBPAState)
				assert.Equal(t, 1, exitCode(err))
			})
		}

		t.Run("region が state に無ければ errBPAState", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, map[string]string{stepBPAShow + ".out": bpaShow(t, map[string]map[string]any{
				bpaAddress("us-east-1"): bpaValues("us-east-1", "us-east-1", bpaMode),
			})})
			require.NoError(t, f.bpaPrepare())
			require.ErrorIs(t, f.bpaReimport("us-east-1,us-west-2"), errBPAState)
		})

		t.Run("region が残っていなければ errLocalNotReady で、terraform を起動しない", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, nil)
			require.NoError(t, f.bpaPrepare())
			require.NoError(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1"))
			require.NoError(t, f.step("local-bpa-import", "-state", f.state))
			f.editState(func(s *ciState) { s.BPARegions = nil })
			require.ErrorIs(t, f.step("local-bpa-show", "-state", f.state), errLocalNotReady)
			assert.Empty(t, f.callsOf(stepBPAShow))
		})

		t.Run("taint されたままなら errBPAState", func(t *testing.T) {
			t.Parallel()
			raw := strings.Replace(bpaShow(t, map[string]map[string]any{bpaAddress("us-east-1"): bpaValues("us-east-1", "us-east-1", bpaMode)}),
				`"values":{"aws_region"`, `"tainted":true,"values":{"aws_region"`, 1)
			require.Contains(t, raw, `"tainted":true`)
			f := newBPAFlow(t, map[string]string{stepBPAShow + ".out": raw})
			require.NoError(t, f.bpaPrepare())
			require.ErrorIs(t, f.bpaReimport("us-east-1"), errBPAState)
		})

		t.Run("show の出力を読めなければ errBPAShow で、終了コード 2", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, map[string]string{stepBPAShow + ".out": "not json"})
			require.NoError(t, f.bpaPrepare())
			err := f.bpaReimport("us-east-1")
			require.ErrorIs(t, err, errBPAShow)
			assert.Equal(t, 2, exitCode(err))
		})

		t.Run("show が落ちれば errBPATerraform", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, map[string]string{stepBPAShow + ".rc": "1"})
			require.NoError(t, f.bpaPrepare())
			require.ErrorIs(t, f.bpaReimport("us-east-1"), errBPATerraform)
		})

		t.Run("取り込みが終わっていなければ、terraform を起動しない", func(t *testing.T) {
			t.Parallel()
			f := newBPAFlow(t, nil)
			require.NoError(t, f.bpaPrepare())
			require.NoError(t, f.step("local-bpa-check", "-state", f.state, "-regions", "us-east-1"))
			require.ErrorIs(t, f.step("local-bpa-show", "-state", f.state), errLocalNotReady)
			assert.Empty(t, f.callsOf(stepBPAShow))
		})
	})
}

func bpaDiag(region string) streamDiagnostic {
	return streamDiagnostic{Severity: "error", Address: bpaAddress(region),
		Summary: "waiting for VPC Block Public Access Options (" + region + ") create",
		Detail:  "unexpected state 'default-state', wanted target 'update-complete'. last error: Default State"}
}

func Test_bpaDefaultState(t *testing.T) {
	t.Parallel()

	t.Run("summary の region を返す", func(t *testing.T) {
		t.Parallel()
		region, ok := bpaDefaultState(bpaDiag("us-west-2"))
		assert.True(t, ok)
		assert.Equal(t, "us-west-2", region)
	})

	for name, fn := range map[string]func(*streamDiagnostic){
		"別の型の address": func(d *streamDiagnostic) { d.Address = "aws_x.this" },
		"update の待ち": func(d *streamDiagnostic) {
			d.Summary = "waiting for VPC Block Public Access Options (us-west-2) update"
		},
		"待ちの打ち切り": func(d *streamDiagnostic) { d.Detail = "timeout while waiting for state to become 'update-complete'" },
		"summary の region の形が違う": func(d *streamDiagnostic) {
			d.Summary = "waiting for VPC Block Public Access Options (111111111111) create"
		},
		"summary の region が region の文法に当たらない": func(d *streamDiagnostic) {
			d.Summary = "waiting for VPC Block Public Access Options (us-foo-bar-1) create"
		},
		"detail が空": func(d *streamDiagnostic) { d.Detail = "" },
	} {
		t.Run(name+"なら当たらない", func(t *testing.T) {
			t.Parallel()
			d := bpaDiag("us-west-2")
			fn(&d)
			_, ok := bpaDefaultState(d)
			assert.False(t, ok)
		})
	}
}

func Test_bpaRecovery(t *testing.T) {
	t.Parallel()

	t.Run("region を並べ替え、重複を除いて、env の入口を名指す", func(t *testing.T) {
		t.Parallel()
		lines := bpaRecovery(streamDiag{BPARegions: []string{"us-west-2", "us-east-1", "us-west-2"}}, "log-archive")
		require.Len(t, lines, 1)
		assert.Contains(t, lines[0], "make local-bpa-reimport-log-archive REGIONS=us-east-1,us-west-2 で")
		assert.Contains(t, lines[0], "apply を走らせ直さない")
		assert.False(t, publicdiag.Valid(lines[0]), "診断の行の文法とは別の行として出す")
	})

	t.Run("入口の無い env では、入口を名指さずに手順書を指す", func(t *testing.T) {
		t.Parallel()
		lines := bpaRecovery(streamDiag{BPARegions: []string{"us-east-1"}}, "qa")
		require.Len(t, lines, 1)
		assert.NotContains(t, lines[0], "make local-bpa-reimport")
		assert.Contains(t, lines[0], "env qa には取り込み直す入口が無い")
		assert.Contains(t, lines[0], "docs/setup/account-baseline.md 3.3")
	})

	t.Run("sandbox では、取り込み直しではなく置き換えの手順書を指す", func(t *testing.T) {
		t.Parallel()
		lines := bpaRecovery(streamDiag{BPARegions: []string{"us-east-1"}}, "sandbox")
		require.Len(t, lines, 1)
		assert.NotContains(t, lines[0], "make local-bpa-reimport")
		assert.Contains(t, lines[0], "docs/setup/account-baseline.md 3.4")
		assert.Contains(t, lines[0], "region us-east-1")
	})

	t.Run("入口を持つとする env は、local.mk が入口を持つ env と一致する", func(t *testing.T) {
		t.Parallel()
		mk, err := os.ReadFile(filepath.Join("..", "..", ".makefiles", "terraform", "operation", "local.mk"))
		require.NoError(t, err)
		var envs []string
		for _, m := range regexp.MustCompile(`(?m)^local-bpa-reimport-([a-z-]+):\n\t\$\(call TF_LOCAL_BPA_REIMPORT,([a-z-]+)\)$`).FindAllStringSubmatch(string(mk), -1) {
			assert.Equal(t, m[1], m[2], "入口の名前と、取り込み直す env が違う")
			envs = append(envs, m[1])
		}
		require.NotEmpty(t, envs, "local.mk から入口を1つも読めない")
		// 入口の名前はレシピの書式と別に数え、上の形で読めない入口を残さない。
		names := regexp.MustCompile(`(?m)^local-bpa-reimport-([a-z-]+)\s*:`).FindAllString(string(mk), -1)
		assert.Len(t, names, len(envs), "local.mk に、上の形で読めない入口がある")
		assert.ElementsMatch(t, envs, bpaEnvs)
	})

	t.Run("該当の診断が無ければ何も足さない", func(t *testing.T) {
		t.Parallel()
		assert.Empty(t, bpaRecovery(streamDiag{}, "admin"))
	})
}
