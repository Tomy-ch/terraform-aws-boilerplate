package replica

import (
	"sync/atomic"

	"github.com/Tomy-ch/terraform-aws-boilerplate/scripts/lib/publicdiag"
)

// 外の package のテスト（replica_test）から、非公開の関数を呼ぶための口。

var StringValues = stringValues

func (rec Record) Invalid(run string, d Declaration) string { return rec.invalid(run, d) }

func (rec Record) KeyARN(arn, id string) bool { return keyARN(arn, id, rec.Region) }

var (
	Run            = run
	ParseArgs      = parseArgs
	Registered     = registered
	ReservedStep   = reservedStep
	Specs          = specs
	ListSteps      = listSteps
	ManagedFlag    = managedFlag
	HasManagedFlag = hasManagedFlag
	FlagName       = flagName
	SavedPlanApply = savedPlanApply
	Unanchored     = unanchored
)

func (a Args) Invalid() string { return a.invalid() }

func (r *Report) Scoped(fields []publicdiag.Field) []publicdiag.Field { return r.scoped(fields) }

func (r *Report) RawLine(text string, fields []publicdiag.Field) { r.line(text, fields) }

func (t Tool) Only(env Env) (Env, func() bool) {
	var breached atomic.Bool

	return t.only(env, &breached), breached.Load
}

// NetworkJSON は、ID で見分ける種類を宣言する、テストの宣言。
const NetworkJSON = networkJSON

func (s StepSpec) Invalid() string { return s.invalid() }
