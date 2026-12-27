// Package journal stores route decisions, audit actions, and system messages.
// Recent entries remain in memory; optional JSONL storage rotates into one
// backup file, keeping at most two files per journal.
package journal

import (
	"cmp"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unsafe"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// Kind selects the route, audit, or system journal.
type Kind string

const (
	Routes Kind = "routes"
	Audit  Kind = "audit"
	System Kind = "system"
)

var Kinds = []Kind{Routes, Audit, System}

// Entry is one journal record; populated fields depend on the journal kind.
type Entry struct {
	DestinationPort uint16 `json:"destination_port,omitempty"`
	storage         entryStorage
	ID              uint64    `json:"id"`
	Time            time.Time `json:"time"`

	// Routing.
	Host       string `json:"host,omitempty"`     // Domain from SNI/Host, or an IP address.
	IP         string `json:"ip,omitempty"`       // Destination IP address.
	Client     string `json:"client,omitempty"`   // Device address including its port.
	ClientName string `json:"-"`                  // Event-time display only; never part of disk or export records.
	Network    string `json:"network,omitempty"`  // tcp or udp.
	Outbound   string `json:"outbound,omitempty"` // Connection ID or direct.
	Rule       string `json:"rule,omitempty"`     // Human-readable matched rule.
	RuleRaw    string `json:"rule_raw,omitempty"` // Original sing-box rule string.

	// Audit.
	Actor    string         `json:"actor,omitempty"`  // user, system, watchdog
	Action   string         `json:"action,omitempty"` // Short action description.
	Target   string         `json:"target,omitempty"` // Affected object: config, firewall, geoip, etc.
	Result   string         `json:"result,omitempty"` // ok, info, warn, error
	Details  string         `json:"details,omitempty"`
	Firewall *FirewallEvent `json:"firewall,omitempty"`

	FirewallApply *FirewallApplyDiagnostic `json:"firewall_apply,omitempty"`

	// System.
	Level   string `json:"level,omitempty"`  // DEBUG, INFO, WARN, ERROR
	Source  string `json:"source,omitempty"` // keenproxy or sing-box.
	Message string `json:"message,omitempty"`
	Count   int    `json:"count,omitempty"` // Consecutive repetition count when greater than one.

	// connectionSource marks a live-only System diagnostic, not export history.
	connectionSource netip.Addr
}

// Fields lists the supported exact-match journal filter fields.
var Fields = map[Kind][]string{
	Routes: {"outbound", "client", "network"},
	Audit:  {"actor", "result", "target"},
	System: {"level", "source"},
}

// field resolves exact-match filter values, removing client ports and normalizing bare IPs.
func (e *Entry) field(name string) string {
	switch name {
	case "outbound":
		return e.Outbound
	case "client":
		if host, _, err := net.SplitHostPort(e.Client); err == nil {
			return host
		}
		value := strings.Trim(e.Client, "[]")
		if addr, err := netip.ParseAddr(value); err == nil {
			return addr.String()
		}
		return e.Client
	case "network":
		return e.Network
	case "actor":
		return e.Actor
	case "result":
		return e.Result
	case "target":
		return e.Target
	case "level":
		return e.Level
	case "source":
		return e.Source
	}
	return ""
}

func (e *Entry) text() string {
	return strings.ToLower(strings.Join([]string{
		e.Host, e.IP, e.Client, e.ClientName, e.Outbound, e.Rule, e.RuleRaw,
		e.Actor, e.Action, e.Target, e.Result, e.Details, e.Level, e.Source, e.Message,
	}, "\x00"))
}

// Options controls in-memory retention, optional disk rotation, and message deduplication.
type Options struct {
	Memory      int    // Maximum recent entries retained in memory.
	MemoryBytes int64  // Maximum retained bytes in memory; independent of MaxBytes.
	File        string // JSONL path; empty keeps entries in memory only.
	MaxBytes    int64  // Maximum bytes per persisted file.
	// Dedup increments the last entry's Count for consecutive matching
	// messages within DedupWindow instead of adding another entry.
	Dedup bool
	// FlushInterval batches disk writes in memory and flushes on a one-shot
	// timer armed only while pending entries exist. Zero keeps writes synchronous
	// unless FlushBytes is set.
	FlushInterval time.Duration
	// FlushBytes triggers an immediate batch flush once pending entries reach
	// this approximate byte size.
	FlushBytes int
	// FlushOnError flushes ERROR entries immediately, rate-limited by errorFlushCooldown.
	FlushOnError bool
}

const (
	// DefaultMemoryBytes bounds retained in-memory journal entries when
	// Options.MemoryBytes is not specified.
	DefaultMemoryBytes int64 = 2 << 20

	// Per-journal in-memory byte budgets used by NewSet.
	RoutesMemoryBytes int64 = 4 << 20
	AuditMemoryBytes  int64 = 1 << 20
	SystemMemoryBytes int64 = 2 << 20

	dedupWindow        = 10 * time.Minute
	persistenceBackoff = time.Minute
	errorFlushCooldown = 30 * time.Second
	maxSubscriberQueue = 256
)

type entryStorage uint8

const (
	pending     entryStorage = iota // Eligible for persistence on insertion or a later repeat.
	savedActive                     // Has a matching record in the active file.
	savedBackup                     // Has a matching record in the retained backup.
	memoryOnly                      // Must not be written, even on a later repeat.
)

// Journal serializes record IDs, bounded history, disk writes, and nonblocking subscribers.
type Journal struct {
	opt        Options
	generation string
	system     *Journal // Memory-only sink for persistence warnings.

	mu             sync.Mutex
	logLevel       string  // Effective minimum severity for JSONL files.
	dedupFrom      uint64  // Do not fold a new event into one from a previous file policy.
	ring           []Entry // Ascending ID order.
	ringBytes      int64   // Retained byte total across ring entries.
	panelCount     int     // Retained panel-only rows anywhere in the ring.
	panelBytes     int64
	panelTail      int    // Retained panel-only suffix, skipped by ordinary deduplication.
	lastOrdinaryID uint64 // Includes discarded ordinary rows so they still interrupt dedup.
	next           uint64
	file           *os.File
	size           int64
	subs           map[*subscriber]struct{}
	retryAt        time.Time // Nonzero while persistence is degraded.
	diskID         uint64    // Highest known persisted ID, including any retained backup.
	rescan         bool        // Reconcile restored history before appending.
	idsReconciled  bool        // Avoid repeating add-time history scans before the next flush.
	pending        []Entry     // Eligible entries buffered in RAM awaiting batch flush.
	pendingBytes   int64
	flushTimer     *time.Timer // Armed only when pending is non-empty.
	flushTimerGen  uint64
	flushDeadline  time.Time // Scheduled fire time for flushTimer.
	lastErrorFlush time.Time // Rate-limits immediate FlushOnError writes.
	closed         bool
}

// New creates a journal and restores persisted history when a file is configured.
func New(opt Options) *Journal {
	if opt.Memory <= 0 {
		opt.Memory = 2000
	}
	if opt.MemoryBytes <= 0 {
		opt.MemoryBytes = DefaultMemoryBytes
	}
	if opt.MaxBytes <= 0 {
		opt.MaxBytes = 1 << 20
	}
	j := &Journal{
		opt:        opt,
		generation: rand.Text(),
		logLevel:   model.System{}.EffectiveLogLevel(),
		next:       1,
		subs:       map[*subscriber]struct{}{},
	}
	if opt.File != "" {
		backupErr, activeErr := j.scanHistory(true)
		j.rescan = backupErr != nil || activeErr != nil
	}
	return j
}

// Generation identifies this in-memory instance even when entry IDs are reused.
func (j *Journal) Generation() string { return j.generation }

// scanHistory checks both files for the ID high-water mark. Only startup loads
// their records into the live ring; recovery must not reuse live IDs.
func (j *Journal) scanHistory(restore bool) (backupErr, activeErr error) {
	firstActive := true
	scan := func(path string, active bool) error {
		f, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		defer f.Close()
		return visitEntries(f, func(e Entry) error {
			j.diskID = max(j.diskID, e.ID)
			if restore {
				e.storage = savedBackup
				if active {
					e.storage = savedActive
					if firstActive && e.ID != 0 {
						firstActive = false
						// A formerly unreadable backup can overlap the active
						// file. Keep live pagination unique; exports keep both.
						n := len(j.ring)
						for n > 0 && j.ring[n-1].ID >= e.ID {
							n--
							j.ringBytes -= entryBytes(&j.ring[n])
						}
						j.ring = slices.Delete(j.ring, n, len(j.ring))
					}
				}
				j.pushLocked(e)
			}
			return nil
		})
	}
	backupErr = scan(j.opt.File+".1", false)
	activeErr = scan(j.opt.File, true)
	j.next = max(j.next, j.diskID+1)
	if restore {
		j.lastOrdinaryID = j.next - 1
	}
	return backupErr, activeErr
}

func (j *Journal) pushLocked(e Entry) bool {
	cost := entryBytes(&e)
	if cost > j.opt.MemoryBytes {
		return false
	}
	if e.connectionSource.IsValid() {
		return j.pushPanelLocked(e, cost)
	}
	j.reclaimPanelLocked(cost)
	drop := 0
	if len(j.ring) >= j.opt.Memory {
		// Compact rather than wrap so returned slices stay ordered. Copying a few
		// thousand entries once per Memory/4 additions is inexpensive.
		drop = len(j.ring) - j.opt.Memory*3/4
	}
	remaining := j.ringBytes
	for i := 0; i < drop; i++ {
		remaining -= entryBytes(&j.ring[i])
	}
	for drop < len(j.ring) && remaining+cost > j.opt.MemoryBytes {
		remaining -= entryBytes(&j.ring[drop])
		drop++
	}
	if drop > 0 {
		kept := copy(j.ring, j.ring[drop:])
		clear(j.ring[kept:])
		j.ring = j.ring[:kept]
		j.ringBytes = remaining
	}
	j.ring = append(j.ring, e)
	j.ringBytes += cost
	j.panelTail = 0
	return true
}

// pushPanelLocked reclaims only older panel diagnostics so optional traffic
// cannot evict native rows or lose their updated counts for export.
func (j *Journal) pushPanelLocked(e Entry, cost int64) bool {
	if len(j.ring)-j.panelCount >= j.opt.Memory || j.ringBytes-j.panelBytes+cost > j.opt.MemoryBytes {
		return false
	}
	j.reclaimPanelLocked(cost)
	j.ring = append(j.ring, e)
	j.ringBytes += cost
	j.panelCount++
	j.panelBytes += cost
	j.panelTail++
	return true
}

// reclaimPanelLocked batches eviction of older optional rows before ordinary
// eviction. Make headroom only in the budgets that triggered compaction.
func (j *Journal) reclaimPanelLocked(cost int64) {
	if j.panelCount == 0 || (len(j.ring) < j.opt.Memory && j.ringBytes+cost <= j.opt.MemoryBytes) {
		return
	}
	rows, bytes := j.opt.Memory, j.opt.MemoryBytes
	if len(j.ring) >= rows {
		rows -= rows / 4
	}
	if j.ringBytes+cost > bytes {
		bytes -= bytes / 4
	}
	tailStart := len(j.ring) - j.panelTail
	read, kept := 0, 0
	if j.panelCount == j.panelTail {
		read, kept = tailStart, tailStart
	}
	remaining := len(j.ring)
	for j.panelCount > 0 && (remaining >= rows || j.ringBytes+cost > bytes) {
		row := &j.ring[read]
		if row.connectionSource.IsValid() {
			size := entryBytes(row)
			j.panelCount--
			j.panelBytes -= size
			j.ringBytes -= size
			remaining--
			if read >= tailStart {
				j.panelTail--
			}
		} else {
			if kept != read {
				j.ring[kept] = *row
			}
			kept++
		}
		read++
	}
	kept += copy(j.ring[kept:], j.ring[read:])
	clear(j.ring[kept:])
	j.ring = j.ring[:kept]
}

func entryBytes(e *Entry) int64 {
	n := int64(unsafe.Sizeof(*e)) +
		int64(len(e.Host)) +
		int64(len(e.IP)) +
		int64(len(e.Client)) +
		int64(len(e.ClientName)) +
		int64(len(e.Network)) +
		int64(len(e.Outbound)) +
		int64(len(e.Rule)) +
		int64(len(e.RuleRaw)) +
		int64(len(e.Actor)) +
		int64(len(e.Action)) +
		int64(len(e.Target)) +
		int64(len(e.Result)) +
		int64(len(e.Details)) +
		int64(len(e.Level)) +
		int64(len(e.Source)) +
		int64(len(e.Message))
	if e.Firewall != nil {
		n += firewallEventBytes(e.Firewall)
	}
	if e.FirewallApply != nil {
		n += firewallApplyBytes(e.FirewallApply)
	}
	return n
}

func firewallEventBytes(f *FirewallEvent) int64 {
	n := int64(unsafe.Sizeof(*f)) +
		int64(len(f.Trigger)) +
		int64(len(f.Outcome)) +
		int64(len(f.ApplyError))
	if f.DurationMS != nil {
		n += int64(unsafe.Sizeof(*f.DurationMS))
	}
	n += firewallCheckBytes(f.Before)
	n += firewallCheckBytes(f.After)
	n += firewallCheckBytes(f.Insert)
	n += restoreDiagnosticBytes(f.Restore)
	return n
}

func firewallApplyBytes(a *FirewallApplyDiagnostic) int64 {
	return int64(unsafe.Sizeof(*a)) +
		restoreDiagnosticBytes(a.Restore) +
		restoreDiagnosticBytes(a.RollbackRestore)
}

func firewallCheckBytes(c *FirewallCheck) int64 {
	if c == nil {
		return 0
	}
	return int64(unsafe.Sizeof(*c)) +
		int64(len(c.Table)) +
		int64(len(c.Chain)) +
		int64(len(c.Target)) +
		int64(len(c.Reason)) +
		int64(len(c.Error))
}

func restoreDiagnosticBytes(r *RestoreDiagnostic) int64 {
	if r == nil {
		return 0
	}
	return int64(unsafe.Sizeof(*r)) +
		int64(len(r.Table)) +
		int64(len(r.Operation)) +
		int64(len(r.Chain)) +
		int64(len(r.Target))
}

// Add appends an entry and returns its assigned ID and timestamp.
func (j *Journal) Add(e Entry) Entry {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	j.mu.Lock()
	e, err := j.addLocked(e)
	j.mu.Unlock()
	if err != nil {
		j.reportPersistenceFailure(err)
	}
	return e
}

// AddConnectionError records a panel-only companion to the native sing-box error.
func (j *Journal) AddConnectionError(source netip.Addr, message string) {
	if !source.IsValid() || message == "" {
		return
	}
	e := Entry{Level: "ERROR", Source: "sing-box", Message: message, connectionSource: source.Unmap().WithZone("")}
	j.Add(e)
}

func (j *Journal) buffered() bool {
	return j.opt.FlushInterval > 0 || j.opt.FlushBytes > 0
}

func (j *Journal) addLocked(e Entry) (Entry, error) {
	skip, previous := 0, j.next-1
	if !e.connectionSource.IsValid() {
		skip, previous = j.panelTail, j.lastOrdinaryID
	}
	if j.opt.Dedup && len(j.ring) > skip {
		last := &j.ring[len(j.ring)-1-skip]
		if last.ID == previous && last.ID >= j.dedupFrom && last.connectionSource == e.connectionSource &&
			last.Level == e.Level && last.Source == e.Source && last.Message == e.Message &&
			e.Time.Sub(last.Time) < dedupWindow {
			last.Count = max(last.Count, 1) + 1
			last.Time = e.Time
			var err error
			if j.buffered() {
				err = j.enqueueLocked(*last)
			} else {
				err = j.writeLocked(last)
			}
			j.publishLocked(*last)
			return *last, err
		}
	}
	e.ID, e.storage = 0, pending
	if e.connectionSource.IsValid() {
		e.storage = memoryOnly
	}
	if j.buffered() {
		var reportErr error
		skipEnqueue := false
		if j.rescan && !j.idsReconciled && j.opt.File != "" && !j.closed && e.storage == pending && e.persistAt(j.logLevel) &&
			(j.retryAt.IsZero() || !time.Now().Before(j.retryAt)) {
			// An unreadable backup does not make the active file unsafe to use.
			// Keep j.rescan set until flushLocked actually persists an entry so
			// skipped oversized records still trigger reconciliation later, while
			// idsReconciled prevents repeating full disk scans on every buffered Add.
			if _, err := j.scanHistory(false); err != nil {
				j.clearPendingLocked()
				reportErr = j.pauseLocked(err)
				skipEnqueue = true
			} else {
				j.idsReconciled = true
			}
		}
		e = j.recordLocked(e)
		if e.ID == 0 {
			return e, reportErr
		}
		if !skipEnqueue {
			reportErr = j.enqueueLocked(e)
		}
		j.publishLocked(e)
		return e, reportErr
	}
	err := j.writeLocked(&e)
	e = j.recordLocked(e)
	if e.ID != 0 {
		j.publishLocked(e)
	}
	return e, err
}

func (j *Journal) recordLocked(e Entry) Entry {
	e.ID = j.next
	if !j.pushLocked(e) && e.connectionSource.IsValid() {
		return Entry{}
	}
	if !e.connectionSource.IsValid() {
		j.lastOrdinaryID = e.ID
	}
	j.next++
	return e
}

// reportPersistenceFailure runs after releasing the failed journal's lock.
// The System journal may be the affected journal; never persist its warning.
func (j *Journal) reportPersistenceFailure(err error) {
	msg := fmt.Sprintf("journal persistence paused for %q: %v", j.opt.File, err)
	fmt.Fprintln(os.Stderr, "keenproxy:", msg)
	if system := j.system; system != nil {
		system.mu.Lock()
		e := system.recordLocked(Entry{Time: time.Now(), Level: "WARN", Source: "keenproxy", Message: msg, storage: memoryOnly})
		system.publishLocked(e)
		system.mu.Unlock()
	}
}

// Route decisions and ordinary audit results have informational severity.
func (e *Entry) persistAt(level string) bool {
	switch level {
	case "silent":
		return false
	case "warning":
		if e.Level == "WARN" || e.Result == "warn" {
			return true
		}
		fallthrough
	case "error":
		return e.Level == "ERROR" || e.Result == "error"
	default:
		return e.Level != "DEBUG" || level == "debug"
	}
}

// writeLocked returns an error only when entering a persistence outage.
// A zero ID marks a new entry that has not been published yet.
func (j *Journal) writeLocked(e *Entry) error {
	if j.opt.File == "" || j.closed || e.storage != pending || !e.persistAt(j.logLevel) || (!j.retryAt.IsZero() && time.Now().Before(j.retryAt)) {
		return nil
	}
	if j.rescan {
		// An unreadable backup does not make the active file unsafe to use.
		if _, err := j.scanHistory(false); err != nil {
			return j.pauseLocked(err)
		}
	}
	if e.ID == 0 {
		e.ID = j.next
	}
	if e.ID <= j.diskID {
		// An ID already published during the outage may belong to older
		// disk history. Keep that live entry in memory only.
		e.storage = memoryOnly
		return nil
	}
	raw, err := json.Marshal(e)
	if err != nil || int64(len(raw)) >= j.opt.MaxBytes {
		e.storage = memoryOnly
		return nil
	}
	n, err := j.appendLocked(append(raw, '\n'))
	if n >= len(raw) {
		// A complete JSON row counts even if only its newline was lost.
		e.storage = savedActive
		j.diskID = e.ID
	}
	if err != nil {
		return j.pauseLocked(err)
	}
	j.rescan = false
	j.retryAt = time.Time{}
	return nil
}

func (j *Journal) enqueueLocked(e Entry) error {
	if j.opt.File == "" || j.closed || e.storage != pending || !e.persistAt(j.logLevel) {
		return nil
	}
	now := time.Now()
	if !j.retryAt.IsZero() && now.Before(j.retryAt) {
		j.clearPendingLocked()
		return nil
	}
	cost := entryBytes(&e)
	if n := len(j.pending); n > 0 && j.pending[n-1].ID == e.ID {
		j.pendingBytes -= entryBytes(&j.pending[n-1])
		j.pending[n-1] = e
		j.pendingBytes += cost
	} else {
		j.pending = append(j.pending, e)
		j.pendingBytes += cost
	}
	flushNow := j.opt.FlushBytes > 0 && j.pendingBytes >= int64(j.opt.FlushBytes)
	var errorCooldownDelay time.Duration
	if !flushNow && j.opt.FlushOnError && e.Level == "ERROR" {
		if j.lastErrorFlush.IsZero() || !now.Before(j.lastErrorFlush.Add(errorFlushCooldown)) {
			j.lastErrorFlush = now
			flushNow = true
		} else {
			errorCooldownDelay = j.lastErrorFlush.Add(errorFlushCooldown).Sub(now)
		}
	}
	if flushNow {
		_, reportErr := j.flushLocked()
		return reportErr
	}
	delay := j.opt.FlushInterval
	if errorCooldownDelay > 0 && (delay <= 0 || errorCooldownDelay < delay) {
		delay = errorCooldownDelay
	}
	if delay > 0 {
		j.armFlushTimerLocked(now, delay)
	}
	return nil
}

func (j *Journal) armFlushTimerLocked(now time.Time, delay time.Duration) {
	deadline := now.Add(delay)
	if j.flushTimer != nil && !deadline.Before(j.flushDeadline) {
		return
	}
	j.stopFlushTimerLocked()
	gen := j.flushTimerGen
	j.flushDeadline = deadline
	j.flushTimer = time.AfterFunc(delay, func() {
		j.flushFromTimer(gen)
	})
}

func (j *Journal) flushFromTimer(gen uint64) {
	j.mu.Lock()
	if j.closed || j.flushTimerGen != gen {
		j.mu.Unlock()
		return
	}
	j.flushTimer = nil
	j.flushDeadline = time.Time{}
	_, reportErr := j.flushLocked()
	j.mu.Unlock()
	if reportErr != nil {
		j.reportPersistenceFailure(reportErr)
	}
}

func (j *Journal) stopFlushTimerLocked() {
	j.flushTimerGen++
	if j.flushTimer != nil {
		j.flushTimer.Stop()
		j.flushTimer = nil
	}
	j.flushDeadline = time.Time{}
}

func (j *Journal) clearPendingLocked() {
	clear(j.pending)
	j.pending = nil
	j.pendingBytes = 0
	j.idsReconciled = false
}

func (j *Journal) setRingStorageLocked(id uint64, st entryStorage) {
	if idx, ok := slices.BinarySearchFunc(j.ring, id, func(e Entry, target uint64) int {
		return cmp.Compare(e.ID, target)
	}); ok {
		j.ring[idx].storage = st
	}
}

type batchRecord struct {
	id      uint64
	jsonEnd int
}

func (j *Journal) writeBatchLocked(batch []byte, records []batchRecord) error {
	n, err := j.file.Write(batch)
	j.size += int64(n)
	for _, rec := range records {
		if n < rec.jsonEnd {
			break
		}
		// A complete JSON row counts even if only its newline was lost.
		j.diskID = max(j.diskID, rec.id)
		j.setRingStorageLocked(rec.id, savedActive)
	}
	return err
}

// flushLocked writes buffered entries to disk. opErr reports any underlying I/O
// failure to direct callers; reportErr is non-nil only when first entering a
// persistence outage so warnings remain bounded to one per outage.
func (j *Journal) flushLocked() (opErr, reportErr error) {
	j.stopFlushTimerLocked()
	if len(j.pending) == 0 || j.opt.File == "" {
		j.clearPendingLocked()
		return nil, nil
	}
	if !j.retryAt.IsZero() && time.Now().Before(j.retryAt) {
		j.clearPendingLocked()
		return nil, nil
	}
	if j.rescan {
		// An unreadable backup does not make the active file unsafe to use.
		if _, err := j.scanHistory(false); err != nil {
			j.clearPendingLocked()
			return err, j.pauseLocked(err)
		}
	}

	var batch []byte
	var records []batchRecord
	wroteAny := false
	flushedError := false

	for i := range j.pending {
		e := &j.pending[i]
		if e.ID <= j.diskID {
			j.setRingStorageLocked(e.ID, memoryOnly)
			continue
		}
		raw, err := json.Marshal(e)
		if err != nil || int64(len(raw)) >= j.opt.MaxBytes {
			j.setRingStorageLocked(e.ID, memoryOnly)
			continue
		}
		lineLen := int64(len(raw)) + 1
		if j.file == nil {
			if err := j.openLocked(); err != nil {
				j.rescan = true
				j.clearPendingLocked()
				return err, j.pauseLocked(err)
			}
		}
		if j.size+int64(len(batch))+lineLen > j.opt.MaxBytes {
			if len(batch) > 0 {
				if err := j.writeBatchLocked(batch, records); err != nil {
					j.clearPendingLocked()
					return err, j.pauseLocked(err)
				}
				wroteAny = true
				batch = batch[:0]
				records = records[:0]
			}
			if j.size > j.opt.MaxBytes-lineLen {
				if err := j.rotateLocked(); err != nil {
					j.clearPendingLocked()
					return err, j.pauseLocked(err)
				}
			}
		}
		if e.Level == "ERROR" {
			flushedError = true
		}
		batch = append(batch, raw...)
		jsonEnd := len(batch)
		batch = append(batch, '\n')
		records = append(records, batchRecord{id: e.ID, jsonEnd: jsonEnd})
	}

	if len(batch) > 0 {
		if err := j.writeBatchLocked(batch, records); err != nil {
			j.clearPendingLocked()
			return err, j.pauseLocked(err)
		}
		wroteAny = true
	}

	j.clearPendingLocked()
	if err := j.closeFileLocked(); err != nil {
		return err, j.pauseLocked(err)
	}
	if wroteAny {
		j.rescan = false
		j.retryAt = time.Time{}
		if j.opt.FlushOnError && flushedError {
			j.lastErrorFlush = time.Now()
		}
	}
	return nil, nil
}

func (j *Journal) pauseLocked(err error) error {
	_ = j.closeFileLocked()
	j.idsReconciled = false
	first := j.retryAt.IsZero()
	j.retryAt = time.Now().Add(persistenceBackoff)
	if first {
		return err
	}
	return nil
}

func (j *Journal) rotateLocked() error {
	if err := j.closeFileLocked(); err != nil {
		return err
	}
	if err := os.Rename(j.opt.File, j.opt.File+".1"); err != nil {
		j.rescan = true
		return err
	}
	// Rotation replaces the previous backup. Keep in-memory rows, but
	// only the previous active rows can still match a disk backup row.
	for i := range j.ring {
		switch j.ring[i].storage {
		case savedBackup:
			j.ring[i].storage = memoryOnly
		case savedActive:
			j.ring[i].storage = savedBackup
		}
	}
	f, err := os.OpenFile(j.opt.File, os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		j.rescan = true
		return err
	}
	j.file, j.size = f, 0
	return nil
}

func (j *Journal) appendLocked(raw []byte) (int, error) {
	if j.file == nil {
		if err := j.openLocked(); err != nil {
			j.rescan = true
			return 0, err
		}
	}
	if j.size > j.opt.MaxBytes-int64(len(raw)) {
		if err := j.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := j.file.Write(raw)
	j.size += int64(n)
	return n, err
}

func (j *Journal) openLocked() error {
	if err := os.MkdirAll(filepath.Dir(j.opt.File), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(j.opt.File, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	j.file = f
	st, err := f.Stat()
	if err != nil {
		return err
	}
	j.size = st.Size()
	// A partial write can leave an unterminated line. Separate it from the
	// next entry unless the current file already needs to be rotated.
	if j.size > 0 && j.size < j.opt.MaxBytes {
		var tail [1]byte
		if _, err := f.ReadAt(tail[:], j.size-1); err != nil {
			return err
		}
		if tail[0] != '\n' {
			n, err := f.WriteString("\n")
			j.size += int64(n)
			return err
		}
	}
	return nil
}

type queuedEntry struct {
	entry Entry
	bytes int64
}

// subscriber bounds queued live entries by both count and retained bytes so
// slow stream consumers cannot pin unbounded memory or block journal writers.
type subscriber struct {
	out      chan Entry
	notify   chan struct{}
	done     chan struct{}
	pumpDone chan struct{}
	maxBytes int64

	mu           sync.Mutex
	queue        []queuedEntry
	outBytes     int64
	sendingBytes int64
	sending      bool
	queuedBytes  int64
	queuedCount  int
	closed       bool
}

func newSubscriber(maxBytes int64) *subscriber {
	s := &subscriber{
		out:      make(chan Entry, 1),
		notify:   make(chan struct{}, 1),
		done:     make(chan struct{}),
		pumpDone: make(chan struct{}),
		maxBytes: maxBytes,
	}
	go s.pump()
	return s
}

func (s *subscriber) reclaimOutLocked() {
	if !s.sending && s.outBytes > 0 && len(s.out) == 0 {
		s.queuedBytes -= s.outBytes
		s.queuedCount--
		s.outBytes = 0
	}
}

func (s *subscriber) enqueue(e Entry, cost int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.reclaimOutLocked()
	if cost > s.maxBytes || s.queuedCount >= maxSubscriberQueue || s.queuedBytes+cost > s.maxBytes {
		return
	}
	if !s.sending && len(s.queue) == 0 && s.outBytes == 0 {
		s.out <- e
		s.outBytes = cost
		s.queuedBytes += cost
		s.queuedCount++
		return
	}
	s.queue = append(s.queue, queuedEntry{entry: e, bytes: cost})
	s.queuedBytes += cost
	s.queuedCount++
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

func (s *subscriber) pump() {
	defer close(s.pumpDone)
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		if len(s.queue) == 0 {
			s.mu.Unlock()
			select {
			case <-s.notify:
				continue
			case <-s.done:
				return
			}
		}
		item := s.queue[0]
		s.queue[0] = queuedEntry{}
		s.queue = s.queue[1:]
		if len(s.queue) == 0 {
			s.queue = nil
		}
		s.sending = true
		s.sendingBytes = item.bytes
		s.mu.Unlock()

		select {
		case s.out <- item.entry:
			s.mu.Lock()
			if s.closed {
				s.mu.Unlock()
				return
			}
			if s.outBytes > 0 {
				s.queuedBytes -= s.outBytes
				s.queuedCount--
			}
			s.outBytes = s.sendingBytes
			s.sendingBytes = 0
			s.sending = false
			s.mu.Unlock()
		case <-s.done:
			return
		}
	}
}

func (s *subscriber) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	clear(s.queue)
	s.queue = nil
	s.queuedBytes = 0
	s.queuedCount = 0
	s.outBytes = 0
	s.sendingBytes = 0
	s.sending = false
	close(s.done)
	s.mu.Unlock()
	<-s.pumpDone
}

func (j *Journal) publishLocked(e Entry) {
	if len(j.subs) == 0 || entryBytes(&e) > j.opt.MemoryBytes {
		return
	}
	e = shown(e)
	cost := entryBytes(&e)
	if cost > j.opt.MemoryBytes {
		return
	}
	for sub := range j.subs {
		sub.enqueue(e, cost)
	}
}

// Subscribe streams new entries and Count updates; callers must invoke cancel.
func (j *Journal) Subscribe() (<-chan Entry, func()) {
	sub := newSubscriber(j.opt.MemoryBytes)
	j.mu.Lock()
	j.subs[sub] = struct{}{}
	j.mu.Unlock()
	return sub.out, func() {
		j.mu.Lock()
		delete(j.subs, sub)
		j.mu.Unlock()
		sub.close()
	}
}

// Query combines free text, exact field filters, and older-page pagination.
type Query struct {
	Text           string            // Case-insensitive substring across all fields.
	Filters        map[string]string // Field name to exact value.
	Before         uint64            // Only smaller IDs, for older-page pagination.
	Limit          int
	HideQUICCancel bool // Omit exact sing-box remote stream cancellations with code zero.
}

func (q Query) match(e *Entry) bool {
	if q.HideQUICCancel && e.Level == "ERROR" && e.Source == "sing-box" && reQUICCancel.MatchString(e.Message) {
		return false
	}
	for k, v := range q.Filters {
		if v != "" && e.field(k) != v {
			return false
		}
	}
	return q.Text == "" || strings.Contains(e.text(), strings.ToLower(q.Text)) ||
		// The panel shows the single-line Message, so its displayed or original
		// fragment both match; other fields are shown and searched as stored.
		strings.Contains(strings.ToLower(e.panelMessage()), strings.ToLower(singleLine(q.Text)))
}

// Page contains newest-first matches, pagination state, and all-history filter facets.
type Page struct {
	Generation string  `json:"generation"`
	Entries    []Entry `json:"entries"`
	HasMore    bool    `json:"has_more"`
	// Facets contains column-filter values across the whole in-memory journal.
	Facets map[string][]string `json:"facets"`
	// ClientNames labels the client facet with the event-time names retained in
	// memory. Like Entry.ClientName, only the authenticated panel may expose it.
	ClientNames map[string][]string `json:"-"`
}

// Find returns matching entries from newest to oldest.
func (j *Journal) Find(q Query, fields []string) Page {
	if q.Limit <= 0 || q.Limit > 1000 {
		q.Limit = 50
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	p := Page{Generation: j.generation, Entries: []Entry{}, Facets: map[string][]string{}, ClientNames: map[string][]string{}}
	seen := map[string]map[string]bool{}
	for _, f := range fields {
		seen[f] = map[string]bool{}
	}
	for i := len(j.ring) - 1; i >= 0; i-- {
		e := &j.ring[i]
		for _, f := range fields {
			if v := e.field(f); v != "" && !seen[f][v] {
				seen[f][v] = true
				p.Facets[f] = append(p.Facets[f], v)
			}
		}
		if e.ClientName != "" && seen["client"] != nil {
			if ip := e.field("client"); !slices.Contains(p.ClientNames[ip], e.ClientName) {
				p.ClientNames[ip] = append(p.ClientNames[ip], e.ClientName)
			}
		}
		if q.Before != 0 && e.ID >= q.Before {
			continue
		}
		if !q.match(e) {
			continue
		}
		if len(p.Entries) == q.Limit {
			p.HasMore = true
			continue
		}
		p.Entries = append(p.Entries, shown(*e))
	}
	for _, v := range p.Facets {
		slices.Sort(v)
	}
	return p
}

// Export writes text entries since the requested time, reading disk when
// enabled and applying mask to redact secrets.
func (j *Journal) Export(w io.Writer, kind Kind, since time.Time, mask func(string) string) error {
	return j.Visit(func(e Entry) error {
		if e.Time.Before(since) {
			return nil
		}
		line := Format(kind, e)
		if mask != nil {
			line = mask(line)
		}
		// Redact first so control characters cannot split a secret before masking.
		_, err := io.WriteString(w, singleLine(line)+"\n")
		return err
	})
}

// shown returns the panel copy of an entry, shared by history pages and the
// live stream. The ring keeps the original text so export redaction matches
// secrets exactly.
func shown(e Entry) Entry {
	e.Message = e.panelMessage()
	e.connectionSource = netip.Addr{}
	return e
}

func (e *Entry) panelMessage() string {
	msg := singleLine(e.Message)
	if e.connectionSource.IsValid() {
		return "Client connection error from " + e.connectionSource.String() + ": " + msg
	}
	return msg
}

// singleLine replaces control characters and Unicode line separators so one
// record stays on one line. It changes the text, so apply it after redaction.
func singleLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return unicode.ReplacementChar
		}
		return r
	}, s)
}

// Format renders one journal entry as a single export line.
func Format(kind Kind, e Entry) string {
	ts := e.Time.Format("2006-01-02 15:04:05")
	switch kind {
	case Routes:
		host := e.Host
		if e.IP != "" && e.IP != e.Host {
			host += " (" + e.IP + ")"
		}
		return ts + "  " + e.Client + " → " + host + "  " + e.Network + "  " + e.Outbound + "  " + e.Rule
	case Audit:
		return ts + "  " + e.Actor + "  " + e.Result + "  " + e.Action + " [" + e.Target + "]  " + e.Details
	default:
		s := ts + "  " + e.Level + "  " + e.Source + "  " + e.Message
		if e.Count > 1 {
			s += " (×" + strconv.Itoa(e.Count) + ")"
		}
		return s
	}
}

// Flush writes any buffered journal entries to disk.
func (j *Journal) Flush() error {
	j.mu.Lock()
	opErr, reportErr := j.flushLocked()
	j.mu.Unlock()
	if reportErr != nil {
		j.reportPersistenceFailure(reportErr)
	}
	return opErr
}

// Close flushes buffered entries and releases the optional append file under the journal lock.
func (j *Journal) Close() {
	j.mu.Lock()
	j.closed = true
	_, reportErr := j.flushLocked()
	_ = j.closeFileLocked()
	j.mu.Unlock()
	if reportErr != nil {
		j.reportPersistenceFailure(reportErr)
	}
}

func (j *Journal) closeFileLocked() error {
	if j.file == nil {
		return nil
	}
	err := j.file.Close()
	j.file = nil
	return err
}

// Set contains the daemon's route, audit, and system journals.
type Set map[Kind]*Journal

// Flush writes buffered entries for every journal in the set.
func (s Set) Flush() error {
	var errs []error
	for _, j := range s {
		if j != nil {
			if err := j.Flush(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// SetLogLevel changes future writes without clearing live or on-disk history.
func (s Set) SetLogLevel(level string) {
	level = model.System{LogLevel: level}.EffectiveLogLevel()
	for _, j := range s {
		j.mu.Lock()
		if j.logLevel != level {
			j.logLevel = level
			j.dedupFrom = j.next
		}
		j.mu.Unlock()
	}
}

// NewSet creates journals in dir, or memory-only journals when dir is empty.
func NewSet(dir string) Set {
	file := func(name string) string {
		if dir == "" {
			return ""
		}
		return filepath.Join(dir, name+".jsonl")
	}
	set := Set{
		Routes: New(Options{
			Memory: 5000, MemoryBytes: RoutesMemoryBytes, File: file("routes"), MaxBytes: 4 << 20,
			FlushInterval: 30 * time.Minute, FlushBytes: 256 << 10,
		}),
		Audit: New(Options{
			Memory: 2000, MemoryBytes: AuditMemoryBytes, File: file("audit"), MaxBytes: 1 << 20,
			FlushInterval: 10 * time.Second, FlushBytes: 16 << 10,
		}),
		System: New(Options{
			Memory: 3000, MemoryBytes: SystemMemoryBytes, File: file("system"), MaxBytes: 2 << 20, Dedup: true,
			FlushInterval: 30 * time.Minute, FlushBytes: 64 << 10, FlushOnError: true,
		}),
	}
	for _, j := range set {
		j.system = set[System]
	}
	return set
}
