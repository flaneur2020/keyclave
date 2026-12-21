package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	maxLogBytes    = 5 * 1024 * 1024 // 5 MB rotation threshold
	maxMemoryItems = 500
)

// Decision records the outcome of a signing request.
type Decision string

const (
	DecisionApproved Decision = "approved"
	DecisionCached   Decision = "cached"
	DecisionNotify   Decision = "notify-only"
	DecisionNothing  Decision = "nothing"
	DecisionDenied   Decision = "denied"
	DecisionTimedOut Decision = "timed-out"
	DecisionError    Decision = "error"
)

// Entry represents a single audited signing event.
type Entry struct {
	Timestamp   time.Time `json:"timestamp"`
	KeyID       string    `json:"key_id"`
	KeyName     string    `json:"key_name"`
	Fingerprint string    `json:"fingerprint"`
	Backend     string    `json:"backend"`
	CallerPID   int       `json:"caller_pid"`
	CallerExe   string    `json:"caller_exe"`
	CallerCmd   string    `json:"caller_cmd,omitempty"`
	Purpose     string    `json:"purpose"`
	SSHUser     string    `json:"ssh_user,omitempty"`
	IsForwarded bool      `json:"is_forwarded,omitempty"`
	Decision    Decision  `json:"decision"`
	Verifier    string    `json:"verifier,omitempty"`
	Detail      string    `json:"detail,omitempty"`
}

// Logger persists audit entries to JSONL and broadcasts live events to subscribers.
type Logger struct {
	mu      sync.RWMutex
	path    string
	recent  []Entry
	subs    map[uint64]chan Entry
	nextSub uint64
}

// NewLogger initializes an audit logger backed by path and loads recent entries.
func NewLogger(path string) (*Logger, error) {
	l := &Logger{
		path: path,
		subs: make(map[uint64]chan Entry),
	}
	if err := l.loadRecent(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Logger) loadRecent() error {
	f, err := os.Open(l.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var all []Entry
	for scanner.Scan() {
		var e Entry
		if err := json.Unmarshal(scanner.Bytes(), &e); err == nil {
			all = append(all, e)
		}
	}
	if len(all) > maxMemoryItems {
		all = all[len(all)-maxMemoryItems:]
	}
	l.recent = all
	return scanner.Err()
}

// Record appends an audit entry to disk, retains it in memory, and notifies subscribers.
func (l *Logger) Record(e Entry) error {
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}

	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	l.mu.Lock()
	if err := l.rotateIfNeededLocked(); err == nil {
		if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err == nil {
			if f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
				_, _ = f.Write(line)
				_ = f.Close()
			}
		}
	}
	l.recent = append(l.recent, e)
	if len(l.recent) > maxMemoryItems {
		l.recent = l.recent[len(l.recent)-maxMemoryItems:]
	}
	subs := make([]chan Entry, 0, len(l.subs))
	for _, ch := range l.subs {
		subs = append(subs, ch)
	}
	l.mu.Unlock()

	for _, ch := range subs {
		select {
		case ch <- e:
		default:
		}
	}
	return nil
}

func (l *Logger) rotateIfNeededLocked() error {
	info, err := os.Stat(l.path)
	if err != nil {
		return nil
	}
	if info.Size() < maxLogBytes {
		return nil
	}
	return os.Rename(l.path, l.path+".1")
}

// Recent returns up to limit most recent entries (newest first).
func (l *Logger) Recent(limit int) []Entry {
	l.mu.RLock()
	defer l.mu.RUnlock()

	n := len(l.recent)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]Entry, limit)
	for i := 0; i < limit; i++ {
		out[i] = l.recent[n-1-i]
	}
	return out
}

// Clear empties both the in-memory list and the on-disk audit log.
func (l *Logger) Clear() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.recent = nil
	if err := os.Remove(l.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Subscribe returns a channel of future audit entries and an unsubscribe function.
func (l *Logger) Subscribe() (<-chan Entry, func()) {
	l.mu.Lock()
	id := l.nextSub
	l.nextSub++
	ch := make(chan Entry, 32)
	l.subs[id] = ch
	l.mu.Unlock()

	return ch, func() {
		l.mu.Lock()
		if existing, ok := l.subs[id]; ok {
			delete(l.subs, id)
			close(existing)
		}
		l.mu.Unlock()
	}
}
