package issues

import "slices"

// RiskSpan represents a contiguous run on a single device. Each severity
// contributes at most two runs (open and waived). Only their boundaries
// are required to skip a deep offset.
type RiskSpan struct {
	First      Risk
	Begin, End int
}

// RiskSpans records run boundaries for the sorted risks of one device.
func RiskSpans(dst []RiskSpan, rows []Risk) []RiskSpan {
	for i := 0; i < len(rows); {
		j := i + 1
		for j < len(rows) && rows[j].Rank == rows[i].Rank && rows[j].Open == rows[i].Open {
			j++
		}
		dst = append(dst, RiskSpan{First: Risk{Device: rows[i].Device, Rank: rows[i].Rank, Open: rows[i].Open}, Begin: i, End: j})
		i = j
	}
	return dst
}

// SelectSpans sorts spans in place and selects a window of the global order.
func SelectSpans(spans []RiskSpan, offset, limit int) map[string][]RiskSpan {
	slices.SortFunc(spans, func(a, b RiskSpan) int { return CompareRisk(a.First, b.First) })
	selected := make(map[string][]RiskSpan)
	for _, span := range spans {
		n := span.End - span.Begin
		if offset >= n {
			offset -= n
			continue
		}
		span.Begin += offset
		offset = 0
		span.End = min(span.End, span.Begin+limit)
		key := span.First.Device
		selected[key] = append(selected[key], span)
		limit -= span.End - span.Begin
		if limit == 0 {
			break
		}
	}
	return selected
}
