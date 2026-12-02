package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxRingLines = 500
	maxLogBytes  = 1 << 20 // 1 MiB before rotation
)

type Logger struct {
	mu         sync.Mutex
	level      int
	ring       []string
	filePath   string
	file       *os.File
	fileBytes  int64
	alsoStderr bool
}

func parseLevel(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return 0
	case "info", "":
		return 1
	case "warn", "warning":
		return 2
	case "error":
		return 3
	default:
		return 1
	}
}

func NewLogger(filePath, level string, alsoStderr bool) *Logger {
	l := &Logger{
		level:      parseLevel(level),
		ring:       make([]string, 0, maxRingLines),
		filePath:   filePath,
		alsoStderr: alsoStderr,
	}
	if filePath != "" {
		l.openFileLocked()
	}
	return l
}

func (l *Logger) SetLevel(level string) {
	l.mu.Lock()
	l.level = parseLevel(level)
	l.mu.Unlock()
}

func (l *Logger) Log(level, format string, args ...any) {
	lvl := parseLevel(level)
	l.mu.Lock()
	defer l.mu.Unlock()
	if lvl < l.level {
		return
	}
	ts := time.Now().Format("2006-01-02 15:04:05")
	tag := strings.ToUpper(level)
	line := fmt.Sprintf("%s [%s] %s", ts, tag, fmt.Sprintf(format, args...))

	if len(l.ring) >= maxRingLines {
		copy(l.ring, l.ring[1:])
		l.ring[len(l.ring)-1] = line
	} else {
		l.ring = append(l.ring, line)
	}

	if l.alsoStderr {
		fmt.Fprintln(os.Stderr, line)
	}
	if l.file != nil {
		n, err := fmt.Fprintln(l.file, line)
		if err == nil {
			l.fileBytes += int64(n)
			if l.fileBytes >= maxLogBytes {
				l.rotateLocked()
			}
		}
	}
}

func (l *Logger) Recent(limit int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if limit <= 0 || limit > len(l.ring) {
		limit = len(l.ring)
	}
	start := len(l.ring) - limit
	out := make([]string, limit)
	copy(out, l.ring[start:])
	return out
}

func (l *Logger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}

func (l *Logger) openFileLocked() {
	if err := os.MkdirAll(filepath.Dir(l.filePath), 0o755); err != nil {
		return
	}
	f, err := os.OpenFile(l.filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	if st, err := f.Stat(); err == nil {
		l.fileBytes = st.Size()
	}
	l.file = f
}

func (l *Logger) rotateLocked() {
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
	_ = os.Rename(l.filePath, l.filePath+".old")
	l.fileBytes = 0
	l.openFileLocked()
}
