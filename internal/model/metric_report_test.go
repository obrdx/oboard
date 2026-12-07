package model

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestMetricReportJSONContract(t *testing.T) {
	encoded, err := json.Marshal(MetricReport{ReportID: "report-1", SampledAt: time.Unix(1, 0).UTC(), CPUUsagePercent: 12.5, DiskUsedBytes: 7, NetworkDownloadBPS: 9})
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, key := range []string{`"report_id"`, `"sampled_at"`, `"cpu_usage_percent"`, `"memory_used_bytes"`, `"memory_total_bytes"`, `"disk_used_bytes"`, `"disk_total_bytes"`, `"tcp_connection_count"`, `"udp_connection_count"`, `"process_count"`, `"network_upload_bps"`, `"network_download_bps"`} {
		if !strings.Contains(text, key) {
			t.Fatalf("metric report JSON missing %s: %s", key, text)
		}
	}
	if strings.Contains(text, `"server_id"`) || strings.Contains(text, `"status"`) {
		t.Fatalf("metric report JSON widened contract: %s", text)
	}
}

func TestDeriveHostBootedAtRejectsUint64Overflow(t *testing.T) {
	seen := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	prev := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	// Values that wrap time.Duration(uptimeSeconds)*time.Second negative must not produce future boot times.
	for _, bogus := range []uint64{0, uint64(MaxReportedHostUptime/time.Second) + 1, 1 << 40, (1 << 63) / uint64(time.Second), ^uint64(0)} {
		got := DeriveHostBootedAt(&prev, bogus, seen)
		if got == nil || !got.Equal(prev) {
			t.Fatalf("uptime=%d returned %v, want preserved previous %v", bogus, got, prev)
		}
		if gotNil := DeriveHostBootedAt(nil, bogus, seen); gotNil != nil {
			t.Fatalf("uptime=%d with nil previous returned %v, want nil", bogus, gotNil)
		}
	}
	valid := DeriveHostBootedAt(nil, 3600, seen)
	if valid == nil || !valid.Equal(seen.Add(-time.Hour)) {
		t.Fatalf("valid uptime returned %v", valid)
	}
}
