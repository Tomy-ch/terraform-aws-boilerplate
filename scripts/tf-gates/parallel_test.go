package main

import (
	"flag"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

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

	t.Run("すべての i を1回ずつ配り、同時に走るのは jobs 本まで", func(t *testing.T) {
		t.Parallel()
		// 3本が揃うまで誰も返さないので、jobs 本まで同時に走ることと、それを超えないことを、時間に頼らずに見る。
		var cur, peak atomic.Int32
		var mu sync.Mutex
		var got []int
		gate := make(chan struct{})
		var arrived atomic.Int32
		n := forEachBounded(9, 3, func(i int, _ func()) {
			c := cur.Add(1)
			for p := peak.Load(); c > p; p = peak.Load() {
				if peak.CompareAndSwap(p, c) {
					break
				}
			}
			if arrived.Add(1) == 3 {
				close(gate)
			}
			<-gate
			mu.Lock()
			got = append(got, i)
			mu.Unlock()
			cur.Add(-1)
		})
		assert.Equal(t, 9, n)
		slices.Sort(got)
		assert.Equal(t, []int{0, 1, 2, 3, 4, 5, 6, 7, 8}, got)
		assert.Equal(t, int32(3), peak.Load())
	})

	t.Run("jobs が 1 なら、1本ずつ昇順に走る", func(t *testing.T) {
		t.Parallel()
		var got []int
		var cur, peak atomic.Int32
		assert.Equal(t, 4, forEachBounded(4, 1, func(i int, _ func()) {
			if c := cur.Add(1); c > peak.Load() {
				peak.Store(c)
			}
			got = append(got, i)
			cur.Add(-1)
		}))
		assert.Equal(t, []int{0, 1, 2, 3}, got)
		assert.Equal(t, int32(1), peak.Load())
	})

	t.Run("jobs が 0 以下なら 1 として扱う", func(t *testing.T) {
		t.Parallel()
		var got []int
		assert.Equal(t, 3, forEachBounded(3, 0, func(i int, _ func()) { got = append(got, i) }))
		assert.Equal(t, []int{0, 1, 2}, got, "直列なので、同期なしで追記しても競合しない")
	})

	t.Run("n が 0 なら fn を呼ばずに 0 を返す", func(t *testing.T) {
		t.Parallel()
		called := false
		assert.Equal(t, 0, forEachBounded(0, 4, func(int, func()) { called = true }))
		assert.False(t, called)
	})

	t.Run("stop を呼ぶと、まだ配っていない i を配らず、走っている fn の終わりを待つ", func(t *testing.T) {
		t.Parallel()
		// i=0 は、i=1 が stop を呼び終えるまで返さない。空いた枠は stop の後にしか生まれないので、i=2 は配られない。
		stopped := make(chan struct{})
		var finished atomic.Bool
		var calls atomic.Int32
		n := forEachBounded(10, 2, func(i int, stop func()) {
			calls.Add(1)
			switch i {
			case 0:
				<-stopped
				finished.Store(true)
			case 1:
				stop()
				close(stopped)
			}
		})
		assert.Equal(t, 2, n, "止めた i までの連続した i だけを配る")
		assert.Equal(t, int32(2), calls.Load())
		assert.True(t, finished.Load(), "走っていた fn の終わりを待ってから返る")
	})

	t.Run("jobs が 1 で stop を呼ぶと、次の i を配らない", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		n := forEachBounded(5, 1, func(i int, stop func()) {
			calls.Add(1)
			if i == 2 {
				stop()
			}
		})
		assert.Equal(t, 3, n)
		assert.Equal(t, int32(3), calls.Load())
	})
}
