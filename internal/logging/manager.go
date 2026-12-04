package logging

import (
	"archive/zip"
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMaxBytes = int64(32 << 20)
	DefaultBackups  = 5
)

type Config struct {
	MaxBytes int64
	Backups  int
}

type FileInfo struct {
	Name      string    `json:"name"`
	SizeBytes int64     `json:"size_bytes"`
	Modified  time.Time `json:"modified_at"`
}

type Snapshot struct {
	Content        string     `json:"content"`
	LineCount      int        `json:"line_count"`
	Files          []FileInfo `json:"files"`
	TotalSizeBytes int64      `json:"total_size_bytes"`
	MaxSizeBytes   int64      `json:"max_size_bytes"`
	Backups        int        `json:"backups"`
}

type Manager struct {
	mu     sync.Mutex
	path   string
	config Config
	file   *os.File
	size   int64
	closed bool
}

var sensitiveValue = regexp.MustCompile(`(?i)(authorization|agent_token|api_token|token|password|private_key|secret|psk|userkey|uuid)(["'=:\s]+)([^\s",}]+)`)
var logURL = regexp.MustCompile(`https?://[^\s"<>]+`)
var telegramCredential = regexp.MustCompile(`(?i)(/bot)[0-9]+(?::|%3a)[A-Za-z0-9_-]+`)
var bearerValue = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]+`)

func New(path string, config Config) (*Manager, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("log path is empty")
	}
	config = normalizeConfig(config)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	m := &Manager{path: path, config: config}
	if err := m.openLocked(); err != nil {
		return nil, err
	}
	return m, nil
}

func normalizeConfig(config Config) Config {
	if config.MaxBytes <= 0 {
		config.MaxBytes = DefaultMaxBytes
	}
	if config.Backups < 0 {
		config.Backups = 0
	}
	if config.Backups > 20 {
		config.Backups = 20
	}
	return config
}

func (m *Manager) Path() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.path
}

func (m *Manager) Write(p []byte) (int, error) {
	return m.writeRedacted(redact(p), len(p))
}

// WriteRedacted writes already-redacted bytes without re-running secret regexes.
func (m *Manager) WriteRedacted(clean []byte) (int, error) {
	return m.writeRedacted(clean, len(clean))
}

func (m *Manager) writeRedacted(clean []byte, origLen int) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, os.ErrClosed
	}
	if int64(len(clean)) > m.config.MaxBytes {
		clean = clean[int64(len(clean))-m.config.MaxBytes:]
	}
	if m.size > 0 && m.size+int64(len(clean)) > m.config.MaxBytes {
		if err := m.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := m.file.Write(clean)
	m.size += int64(n)
	if err != nil {
		return n, err
	}
	// Report the original byte count so io.MultiWriter accepts redacted writes.
	return origLen, nil
}

var privateKeyBlock = regexp.MustCompile("(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----")

func redact(p []byte) []byte {
	p = privateKeyBlock.ReplaceAll(p, []byte("[REDACTED PRIVATE KEY]"))
	clean := logURL.ReplaceAllFunc(p, func(raw []byte) []byte {
		parsed, err := url.Parse(string(raw))
		if err != nil {
			return []byte("[REDACTED URL]")
		}
		if parsed.User != nil {
			parsed.User = url.User("REDACTED")
		}
		if parsed.RawQuery != "" {
			parsed.RawQuery = "[REDACTED]"
		}
		if parsed.Fragment != "" {
			parsed.Fragment = "[REDACTED]"
		}
		return []byte(parsed.String())
	})
	clean = telegramCredential.ReplaceAll(clean, []byte("${1}[REDACTED]"))
	clean = bearerValue.ReplaceAll(clean, []byte("Bearer [REDACTED]"))
	clean = sensitiveValue.ReplaceAll(clean, []byte("$1$2[REDACTED]"))
	return clean
}

// Redact removes credentials from log and diagnostic text, including persisted errors.
func Redact(value string) string { return string(redact([]byte(value))) }

// RedactingWriter applies the same secret redaction as the managed log file to
// another sink. Redaction is a property of the log content, not of the file
// destination, so stdout and journald must not be the one place a bearer token
// or credential survives verbatim.
type RedactingWriter struct{ sink io.Writer }

func NewRedactingWriter(sink io.Writer) *RedactingWriter { return &RedactingWriter{sink: sink} }

func (w *RedactingWriter) Write(p []byte) (int, error) {
	if _, err := w.sink.Write(redact(p)); err != nil {
		return 0, err
	}
	// Report the original byte count so io.MultiWriter accepts redacted writes.
	return len(p), nil
}

func (m *Manager) Configure(config Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return os.ErrClosed
	}
	m.config = normalizeConfig(config)
	if m.size > m.config.MaxBytes {
		return m.rotateLocked()
	}
	return m.removeExcessBackupsLocked()
}

func (m *Manager) Config() Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.config
}

func (m *Manager) Rotate() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return os.ErrClosed
	}
	return m.rotateLocked()
}

func (m *Manager) Clear() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return os.ErrClosed
	}
	if err := m.file.Truncate(0); err != nil {
		return err
	}
	if _, err := m.file.Seek(0, io.SeekEnd); err != nil {
		return err
	}
	m.size = 0
	for i := 1; i <= 20; i++ {
		if err := os.Remove(m.backupPath(i)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (m *Manager) Snapshot(limit int, query string) (Snapshot, error) {
	needle := strings.ToLower(strings.TrimSpace(query))
	if needle == "" {
		return m.snapshot(limit, nil)
	}
	return m.snapshot(limit, []string{needle})
}

// SnapshotMatching returns the most recent lines that contain any of the given
// case-insensitive markers. Empty markers select every line.
func (m *Manager) SnapshotMatching(limit int, markers []string) (Snapshot, error) {
	needles := make([]string, 0, len(markers))
	for _, marker := range markers {
		if value := strings.ToLower(strings.TrimSpace(marker)); value != "" {
			needles = append(needles, value)
		}
	}
	return m.snapshot(limit, needles)
}

// SnapshotSelect returns the most recent lines that keep accepts. A caller that
// needs to reach a specific point in the past uses this instead of a line count:
// on a busy Controller the newest few hundred lines can span well under a
// minute, so counting lines never reaches an event from minutes ago. Scanning
// stays bounded by the per-file scan budget and the rotated backup count.
func (m *Manager) SnapshotSelect(limit int, keep func(line string) bool) (Snapshot, error) {
	return m.snapshot(limit, nil, keep)
}

func (m *Manager) snapshot(limit int, needles []string, filters ...func(line string) bool) (Snapshot, error) {
	var keep func(line string) bool
	if len(filters) > 0 {
		keep = filters[0]
	}
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return Snapshot{}, os.ErrClosed
	}
	if err := m.file.Sync(); err != nil {
		return Snapshot{}, err
	}
	files, total, err := m.filesLocked()
	if err != nil {
		return Snapshot{}, err
	}
	selected := make([]string, 0, limit)
	scanLimit := limit
	if len(needles) > 0 || keep != nil {
		scanLimit = limit * 20
		if scanLimit < 5000 {
			scanLimit = 5000
		}
	}
	for i := 0; i <= m.config.Backups && len(selected) < limit; i++ {
		path := m.path
		if i > 0 {
			path = m.backupPath(i)
		}
		lines, readErr := tailFileLines(path, scanLimit)
		if readErr != nil {
			if errors.Is(readErr, os.ErrNotExist) {
				continue
			}
			return Snapshot{}, readErr
		}
		for j := len(lines) - 1; j >= 0 && len(selected) < limit; j-- {
			if !matchesAnyNeedle(lines[j], needles) {
				continue
			}
			if keep != nil && !keep(lines[j]) {
				continue
			}
			selected = append(selected, Redact(lines[j]))
		}
	}
	for left, right := 0, len(selected)-1; left < right; left, right = left+1, right-1 {
		selected[left], selected[right] = selected[right], selected[left]
	}
	content := strings.Join(selected, "\n")
	if content != "" {
		content += "\n"
	}
	return Snapshot{Content: content, LineCount: len(selected), Files: files, TotalSizeBytes: total, MaxSizeBytes: m.config.MaxBytes, Backups: m.config.Backups}, nil
}

func matchesAnyNeedle(line string, needles []string) bool {
	if len(needles) == 0 {
		return true
	}
	lowered := strings.ToLower(line)
	for _, needle := range needles {
		if strings.Contains(lowered, needle) {
			return true
		}
	}
	return false
}

func (m *Manager) WriteZIP(dst io.Writer) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return os.ErrClosed
	}
	if err := m.file.Sync(); err != nil {
		return err
	}
	zw := zip.NewWriter(dst)
	paths := make([]string, 0, m.config.Backups+1)
	for i := m.config.Backups; i >= 1; i-- {
		paths = append(paths, m.backupPath(i))
	}
	paths = append(paths, m.path)
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		header, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		header.Name = filepath.Base(path)
		header.Method = zip.Deflate
		entry, err := zw.CreateHeader(header)
		if err != nil {
			return err
		}
		// #nosec G304 -- paths come only from this manager's configured log path and numbered backups.
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		copyErr := copyRedactedLines(entry, file)
		closeErr := file.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return zw.Close()
}

func copyRedactedLines(dst io.Writer, src io.Reader) error {
	reader := bufio.NewReader(src)
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			if _, writeErr := io.WriteString(dst, Redact(line)); writeErr != nil {
				return writeErr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	return m.file.Close()
}

func (m *Manager) openLocked() error {
	file, err := os.OpenFile(m.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return err
	}
	m.file = file
	m.size = info.Size()
	return nil
}

func (m *Manager) rotateLocked() error {
	if err := m.file.Close(); err != nil {
		return err
	}
	m.file = nil
	reopenAfterError := func(operationErr error) error {
		m.size = 0
		if reopenErr := m.openLocked(); reopenErr != nil {
			return fmt.Errorf("%v; reopen log: %w", operationErr, reopenErr)
		}
		return operationErr
	}
	if m.config.Backups > 0 {
		_ = os.Remove(m.backupPath(m.config.Backups))
		for i := m.config.Backups - 1; i >= 1; i-- {
			if err := os.Rename(m.backupPath(i), m.backupPath(i+1)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return reopenAfterError(err)
			}
		}
		if err := os.Rename(m.path, m.backupPath(1)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return reopenAfterError(err)
		}
	} else if err := os.Remove(m.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return reopenAfterError(err)
	}
	m.size = 0
	return m.openLocked()
}

func (m *Manager) removeExcessBackupsLocked() error {
	for i := m.config.Backups + 1; i <= 20; i++ {
		if err := os.Remove(m.backupPath(i)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (m *Manager) backupPath(index int) string {
	return fmt.Sprintf("%s.%d", m.path, index)
}

func (m *Manager) filesLocked() ([]FileInfo, int64, error) {
	files := []FileInfo{}
	var total int64
	for i := 0; i <= m.config.Backups; i++ {
		path := m.path
		if i > 0 {
			path = m.backupPath(i)
		}
		info, err := os.Stat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, 0, err
		}
		files = append(files, FileInfo{Name: filepath.Base(path), SizeBytes: info.Size(), Modified: info.ModTime()})
		total += info.Size()
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	return files, total, nil
}

func tailFileLines(path string, maxLines int) ([]string, error) {
	if maxLines <= 0 {
		return nil, nil
	}
	// #nosec G304 -- callers pass this manager's configured log path or a numbered backup path.
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	const (
		blockSize        int64 = 32 << 10
		maxTailScanBytes int64 = 8 << 20
	)
	position := info.Size()
	var blocks [][]byte
	var totalBytes int64
	newlineCount := 0
	for position > 0 && newlineCount <= maxLines && totalBytes < maxTailScanBytes {
		readSize := blockSize
		if position < readSize {
			readSize = position
		}
		if remaining := maxTailScanBytes - totalBytes; readSize > remaining {
			readSize = remaining
		}
		position -= readSize
		block := make([]byte, readSize)
		if _, err := file.ReadAt(block, position); err != nil && err != io.EOF {
			return nil, err
		}
		newlineCount += bytes.Count(block, []byte{'\n'})
		blocks = append(blocks, block)
		totalBytes += readSize
	}
	if totalBytes == 0 {
		return nil, nil
	}
	buffer := make([]byte, 0, totalBytes)
	for i := len(blocks) - 1; i >= 0; i-- {
		buffer = append(buffer, blocks[i]...)
	}
	text := strings.TrimRight(string(buffer), "\r\n")
	if text == "" {
		return nil, nil
	}
	lines := strings.Split(text, "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines, nil
}
