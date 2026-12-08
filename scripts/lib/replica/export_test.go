package replica

import "sync/atomic"

// 外の package のテスト（replica_test）から、非公開の関数を呼ぶための口。

var StringValues = stringValues

func (rec Record) Invalid(run string, d Declaration) string { return rec.invalid(run, d) }

func (rec Record) KeyARN(arn, id string) bool { return rec.keyARN(arn, id) }

var (
	Run            = run
	ParseArgs      = parseArgs
	Registered     = registered
	ManagedFlag    = managedFlag
	HasManagedFlag = hasManagedFlag
	FlagName       = flagName
	SavedPlanApply = savedPlanApply
	Unanchored     = unanchored
)

func (a Args) Invalid() string { return a.invalid() }

func (t Tool) Only(env Env) (Env, func() bool) {
	var breached atomic.Bool

	return t.only(env, &breached), breached.Load
}

// NetworkJSON は、ID で見分ける種類を宣言する、テストの宣言。
const NetworkJSON = networkJSON
