package main

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// CPUTopItem 一个占用最高的进程。
type CPUTopItem struct {
	Name string
	CPU  float64
}

type procSample struct {
	ticks uint64 // utime + stime
	name  string
}

// sampleTopCPU 采样当前占用 CPU 最高的 limit 个进程。
// 直接读 /proc（不依赖 psutil）：两次读取每个 pid 的 utime+stime，
// 用增量占总增量的比例算百分比。采样失败或看不到其他进程时返回空列表。
// 注意：若应用跑在容器且未 pid:host，只能看到容器内进程，结果不代表宿主机。
func sampleTopCPU(limit int) []CPUTopItem {
	if limit <= 0 {
		limit = 3
	}
	first := readProcTicks()
	if len(first) == 0 {
		return nil
	}
	time.Sleep(400 * time.Millisecond)
	second := readProcTicks()
	if len(second) == 0 {
		return nil
	}

	var total uint64
	type delta struct {
		name string
		d    uint64
	}
	deltas := make([]delta, 0, len(second))
	for pid, s := range second {
		f, ok := first[pid]
		if !ok || s.ticks < f.ticks {
			continue
		}
		d := s.ticks - f.ticks
		total += d
		deltas = append(deltas, delta{name: s.name, d: d})
	}
	// 同名进程合并（多线程/多实例）
	byName := map[string]uint64{}
	for _, x := range deltas {
		byName[x.name] += x.d
	}
	if total == 0 {
		return nil
	}
	out := make([]CPUTopItem, 0, len(byName))
	for name, d := range byName {
		out = append(out, CPUTopItem{Name: name, CPU: float64(d) * 100 / float64(total)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CPU > out[j].CPU })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// readProcTicks 读取 /proc/<pid>/stat 的 utime+stime 与进程名。
func readProcTicks() map[int]procSample {
	out := map[int]procSample{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		stat, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		name, ticks, ok := parseProcStat(string(stat))
		if !ok {
			continue
		}
		out[pid] = procSample{ticks: ticks, name: name}
	}
	return out
}

// parseProcStat 解析 stat：comm 在 (...) 内，之后字段以空格分隔；
// 第 14 个字段（索引 11）为 utime，第 15 个（索引 12）为 stime。
func parseProcStat(s string) (string, uint64, bool) {
	open := strings.IndexByte(s, '(')
	close := strings.LastIndexByte(s, ')')
	if open < 0 || close < open+1 || close+1 >= len(s) {
		return "", 0, false
	}
	name := s[open+1 : close]
	fields := strings.Fields(s[close+1:])
	// fields[0]=state, [1]=ppid ... utime 是 rest 的第 11 个（0 基），即原始第 14 字段
	if len(fields) < 12 {
		return "", 0, false
	}
	utime, err1 := strconv.ParseUint(fields[11], 10, 64)
	stime, err2 := strconv.ParseUint(fields[12], 10, 64)
	if err1 != nil || err2 != nil {
		return "", 0, false
	}
	return name, utime + stime, true
}
