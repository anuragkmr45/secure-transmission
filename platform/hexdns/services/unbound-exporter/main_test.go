package main

import "testing"

func TestParseStatsRejectsTextAndKeepsCounters(t *testing.T) {
	stats := parseStats("total.num.queries=12\nnum.answer.rcode.NOERROR=11\nthread0.query.queue_time_us.max=not-a-number\n")
	if stats["total.num.queries"] != "12" || stats["num.answer.rcode.NOERROR"] != "11" {
		t.Fatalf("expected numeric counters, got %#v", stats)
	}
	if _, ok := stats["thread0.query.queue_time_us.max"]; ok {
		t.Fatal("non-numeric metric was retained")
	}
}

func TestNormalizedStatsAllowlistPreventsUnboundedLabels(t *testing.T) {
	stats := map[string]string{"num.query.type.A": "3", "num.query.type.PRIVATE99": "9"}
	items := normalizedStats(stats, "num.query.type.", allowedQTypes)
	if len(items) != 1 || items[0].label != "A" {
		t.Fatalf("unexpected normalized metrics: %#v", items)
	}
}
