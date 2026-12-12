package main

import (
	"flag"
	"runtime"
	"sync"
	"sync/atomic"

	"terraform-aws-boilerplate/scripts/lib/xerrors"
)

// jobsFlag は、validate と test が同時に起動する terraform の数の上限を -jobs で受けます。
func jobsFlag(f *flag.FlagSet, jobs *int) {
	f.IntVar(jobs, "jobs", 0, "同時に起動する terraform の数の上限（0 は CPU の数）")
}

// resolveJobs は -jobs の値を、1 以上の上限にします。負の値は errUsage です。
func resolveJobs(jobs, cpus int) (int, error) {
	switch {
	case jobs < 0:
		return 0, xerrors.Wrapf(errUsage, "-jobs %d は 0 以上にする", jobs)
	case jobs > 0:
		return jobs, nil
	case cpus > 0:
		return cpus, nil
	default:
		return 1, nil
	}
}

func defaultJobs(jobs int) (int, error) { return resolveJobs(jobs, runtime.NumCPU()) }

// forEachBounded は、i = 0..n-1 を昇順に配り、fn を同時に jobs 本まで走らせます。fn が stop を呼ぶと、まだ配って
// いない i を配らずに、走っている fn の終わりを待ちます。配った i の数を返します。配った i は 0 から連続します。
// jobs が 1 なら、fn が返ってから次の i を配るので、直列の起動と同じ順と打ち切りになります。
func forEachBounded(n, jobs int, fn func(i int, stop func())) int {
	if jobs < 1 {
		jobs = 1
	}
	sem := make(chan struct{}, jobs)
	var wg sync.WaitGroup
	var stopped atomic.Bool
	stop := func() { stopped.Store(true) }
	i := 0
	for ; i < n; i++ {
		sem <- struct{}{}
		if stopped.Load() {
			<-sem

			break
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(i, stop)
		}(i)
	}
	wg.Wait()

	return i
}
