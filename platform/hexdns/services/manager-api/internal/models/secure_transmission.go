package models

// SecureTransmissionProjection is one transactionally coherent view of the
// HexDNS state exported to Secure Transmission. ObservedState is nil until an
// independent observer has persisted evidence for the exact application RRset.
type SecureTransmissionProjection struct {
	SourceGeneration int64
	Records          []SecureTransmissionProjectionRecord
}

type SecureTransmissionProjectionRecord struct {
	ChangeSet     ZoneChangeSetResult
	Zone          Zone
	ObservedState *ZoneObservedState
}
