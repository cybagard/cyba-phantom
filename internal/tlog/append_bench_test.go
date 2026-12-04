package tlog

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

// proofLoaders is the number of goroutines that call RootAt and ProveInclusion
// while BenchmarkAppendUnderProofs appends.
const proofLoaders = 2

// BenchmarkAppendUnderProofs measures the latency of Append while other
// goroutines call RootAt and ProveInclusion on the same log. Each of these calls
// holds the write lock of the log while it reads tiles, so Append waits for
// them. The log has bigLeaves leaves, so a proof reads tiles of level 0, 1 and
// 2. The ns/op value is the latency of one Append. The setup and the timed
// Append calls call fsync on the tile files, the head file and their
// directories.
func BenchmarkAppendUnderProofs(b *testing.B) {
	dir := filepath.Join(b.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		b.Fatal(err)
	}
	state, err := os.OpenRoot(dir)
	if err != nil {
		b.Fatal(err)
	}
	defer state.Close()
	l, err := OpenLog(state, "tlog")
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	if _, err = l.AppendBatch(batchOf(0, bigLeaves)); err != nil {
		b.Fatal(err)
	}

	var (
		wg    sync.WaitGroup
		stop  = make(chan struct{})
		calls atomic.Int64
		fail  atomic.Pointer[error]
	)
	for range proofLoaders {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				size, root := l.Head()
				got, err := l.RootAt(size)
				if err == nil && got != root {
					err = newError("root", ruleProofRead)
				}
				if err == nil {
					_, err = l.ProveInclusion(size/2, size)
				}
				if err != nil {
					fail.CompareAndSwap(nil, &err)
					return
				}
				calls.Add(2)
			}
		}()
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := l.Append(testEvent(bigLeaves + i)); err != nil {
			b.StopTimer()
			close(stop)
			wg.Wait()
			b.Fatal(err)
		}
	}
	b.StopTimer()
	close(stop)
	wg.Wait()
	if err := fail.Load(); err != nil {
		b.Fatal(*err)
	}
	b.ReportMetric(float64(calls.Load())/float64(b.N), "proofcalls/op")
}

// appendBenchLeaves is the log size before the timed calls. appendBenchBatch is
// the writer batch size in internal/store.
const (
	appendBenchLeaves = 1000
	appendBenchBatch  = 500
)

// openBenchLog opens a new log with appendBenchLeaves leaves. The log grows
// only by b.N calls. Each call changes few tiles, far below maxBatchTiles. The
// log stays far below maxSize. The writes call fsync: safefile has no way to
// skip it.
func openBenchLog(b *testing.B) *Log {
	dir := filepath.Join(b.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		b.Fatal(err)
	}
	state, err := os.OpenRoot(dir)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { state.Close() })
	l, err := OpenLog(state, "tlog")
	if err == nil {
		b.Cleanup(func() { l.Close() })
		_, err = l.AppendBatch(batchOf(0, appendBenchLeaves))
	}
	if err != nil {
		b.Fatal(err)
	}
	return l
}

// BenchmarkAppend measures one Append for each iteration. The ns/op has the
// file writes, renames and the fsync calls of files and directories.
func BenchmarkAppend(b *testing.B) {
	l := openBenchLog(b)
	h := testEvent(appendBenchLeaves)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := l.Append(h); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkAppendFsync measures one Append for each iteration and counts the
// fsync calls. The log is in b.TempDir(). It reports the fsync calls of files,
// of directories, and the sum, for each iteration. The count is the number of
// the steps "sync" and "dirsync" of safefile. The calls are real. The log has
// appendBenchLeaves leaves before the timed calls. The setup counts no call.
func BenchmarkAppendFsync(b *testing.B) {
	l := openBenchLog(b)
	files, dirs := countSyncs(b)
	h := testEvent(appendBenchLeaves)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := l.Append(h); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	n := float64(b.N)
	b.ReportMetric(float64(*files)/n, "file-fsync/op")
	b.ReportMetric(float64(*dirs)/n, "dir-fsync/op")
	b.ReportMetric(float64(*files+*dirs)/n, "fsync/op")
}

// BenchmarkAppendBatch measures one AppendBatch of appendBenchBatch hashes for
// each iteration. The ns/op has the file writes, renames and the fsync calls of
// files and directories.
func BenchmarkAppendBatch(b *testing.B) {
	l := openBenchLog(b)
	hs := batchOf(0, appendBenchBatch)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := l.AppendBatch(hs); err != nil {
			b.Fatal(err)
		}
	}
}
