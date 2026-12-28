package assetintel

import (
	"sync"
	"sync/atomic"
)

func runLimited(n, count int, fn func(i int)) {
	if count <= 0 {
		return
	}
	if n <= 0 {
		for i := 0; i < count; i++ {
			fn(i)
		}
		return
	}
	if n > count {
		n = count
	}
	if n == 1 {
		for i := 0; i < count; i++ {
			fn(i)
		}
		return
	}
	var next atomic.Int64
	var wg sync.WaitGroup
	wg.Add(n)
	for w := 0; w < n; w++ {
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= count {
					return
				}
				fn(i)
			}
		}()
	}
	wg.Wait()
}

func runLimitedUntil(n, count int, fn func(i int) bool) {
	if count <= 0 {
		return
	}
	if n <= 0 || n == 1 {
		for i := 0; i < count; i++ {
			if !fn(i) {
				return
			}
		}
		return
	}
	if n > count {
		n = count
	}
	var next atomic.Int64
	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(n)
	for w := 0; w < n; w++ {
		go func() {
			defer wg.Done()
			for {
				if stop.Load() {
					return
				}
				i := int(next.Add(1)) - 1
				if i >= count {
					return
				}
				if !fn(i) {
					stop.Store(true)
					return
				}
			}
		}()
	}
	wg.Wait()
}
