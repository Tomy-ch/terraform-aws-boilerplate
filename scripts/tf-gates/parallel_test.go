package main

import (
	"flag"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_jobsFlag(t *testing.T) {
	t.Parallel()

	t.Run("-jobs を受け、無ければ 0（CPU の数）", func(t *testing.T) {
		t.Parallel()
		for _, c := range []struct {
			args []string
			want int
		}{{nil, 0}, {[]string{"-jobs", "3"}, 3}} {
			f := flag.NewFlagSet("x", flag.ContinueOnError)
			f.SetOutput(io.Discard)
			var jobs int
			jobsFlag(f, &jobs)
			require.NoError(t, f.Parse(c.args))
			assert.Equal(t, c.want, jobs)
		}
	})
}

func Test_resolveJobs(t *testing.T) {
	t.Parallel()

	for name, c := range map[string]struct {
		jobs, cpus, want int
	}{
		"明示した値はそのまま":          {jobs: 2, cpus: 8, want: 2},
		"0 は CPU の数":          {jobs: 0, cpus: 4, want: 4},
		"0 で CPU の数が取れなければ 1": {jobs: 0, cpus: 0, want: 1},
		"1 は直列":               {jobs: 1, cpus: 16, want: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := resolveJobs(c.jobs, c.cpus)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("負の値は errUsage で、終了コードは 2", func(t *testing.T) {
		t.Parallel()
		_, err := resolveJobs(-1, 4)
		require.ErrorIs(t, err, errUsage)
		assert.Contains(t, err.Error(), "-jobs -1")
		assert.Equal(t, 2, exitCode(err))
	})
}

func Test_defaultJobs(t *testing.T) {
	t.Parallel()

	t.Run("0 は 1 以上の値になり、負の値は errUsage", func(t *testing.T) {
		t.Parallel()
		got, err := defaultJobs(0)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, got, 1)
		_, err = defaultJobs(-2)
		require.ErrorIs(t, err, errUsage)
	})
}

func Test_forEachBounded(t *testing.T) {
	t.Parallel()

	// track は、同時に走った fn の数の最大と、呼ばれた i を記録する。
	track := func(hold time.Duration) (fn func(int) bool, peak func() int32, seen func() []int) {
		var cur, peakN atomic.Int32
		var mu sync.Mutex
		var got []int
		fn = func(i int) bool {
			n := cur.Add(1)
			for {
				m := peakN.Load()
				if n <= m || peakN.CompareAndSwap(m, n) {
					break
				}
			}
			time.Sleep(hold)
			mu.Lock()
			got = append(got, i)
			mu.Unlock()
			cur.Add(-1)
			return false
		}
		return fn, peakN.Load, func() []int { mu.Lock(); defer mu.Unlock(); return slices.Clone(got) }
	}

	t.Run("すべての i を1回ずつ配り、同時に走るのは jobs 本まで", func(t *testing.T) {
		t.Parallel()
		fn, peak, seen := track(20 * time.Millisecond)
		assert.Equal(t, 9, forEachBounded(9, 3, fn))
		got := seen()
		slices.Sort(got)
		assert.Equal(t, []int{0, 1, 2, 3, 4, 5, 6, 7, 8}, got)
		assert.LessOrEqual(t, peak(), int32(3))
		assert.Greater(t, peak(), int32(1), "対照: 並列に走っている")
	})

	t.Run("jobs が 1 なら、1本ずつ昇順に走る", func(t *testing.T) {
		t.Parallel()
		fn, peak, seen := track(time.Millisecond)
		assert.Equal(t, 4, forEachBounded(4, 1, fn))
		assert.Equal(t, []int{0, 1, 2, 3}, seen())
		assert.Equal(t, int32(1), peak())
	})

	t.Run("jobs が 0 以下なら 1 として扱う", func(t *testing.T) {
		t.Parallel()
		fn, peak, _ := track(time.Millisecond)
		assert.Equal(t, 3, forEachBounded(3, 0, fn))
		assert.Equal(t, int32(1), peak())
	})

	t.Run("n が 0 なら fn を呼ばずに 0 を返す", func(t *testing.T) {
		t.Parallel()
		called := false
		assert.Equal(t, 0, forEachBounded(0, 4, func(int) bool { called = true; return false }))
		assert.False(t, called)
	})

	t.Run("fn が止めを返すと、まだ配っていない i を配らず、走っている fn の終わりを待つ", func(t *testing.T) {
		t.Parallel()
		var finished atomic.Bool
		var mu sync.Mutex
		var got []int
		n := forEachBounded(10, 2, func(i int) bool {
			mu.Lock()
			got = append(got, i)
			mu.Unlock()
			if i == 0 {
				time.Sleep(50 * time.Millisecond)
				finished.Store(true)
				return false
			}
			return i == 1
		})
		assert.Equal(t, 2, n, "止めた i までの連続した i だけを配る")
		assert.True(t, finished.Load(), "走っていた fn の終わりを待ってから返る")
		slices.Sort(got)
		assert.Equal(t, []int{0, 1}, got)
	})

	t.Run("jobs が 1 で止めを返すと、次の i を配らない", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		n := forEachBounded(5, 1, func(i int) bool { calls.Add(1); return i == 2 })
		assert.Equal(t, 3, n)
		assert.Equal(t, int32(3), calls.Load())
	})
}
