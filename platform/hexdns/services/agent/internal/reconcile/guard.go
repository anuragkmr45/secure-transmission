package reconcile

import "hexdns.local/agent/internal/state"

type AttemptDecision string

const (
	AttemptNoopEmpty       AttemptDecision = "noop_empty"
	AttemptNoopActive      AttemptDecision = "noop_active"
	AttemptSkipProcessed   AttemptDecision = "skip_processed"
	AttemptRecoverComplete AttemptDecision = "recover_complete"
	AttemptBlockUncertain  AttemptDecision = "block_uncertain"
	AttemptProcess         AttemptDecision = "process"
)

type DiskState struct {
	ActiveConfigVersion  string
	LastKnownGoodVersion string
}

func DecideAttempt(st state.State, desiredVersion string, disk DiskState) AttemptDecision {
	if desiredVersion == "" {
		return AttemptNoopEmpty
	}
	if st.PendingConfigVersion != "" {
		if st.PendingConfigVersion == desiredVersion &&
			disk.ActiveConfigVersion == desiredVersion &&
			disk.LastKnownGoodVersion == desiredVersion {
			return AttemptRecoverComplete
		}
		return AttemptBlockUncertain
	}
	if st.ActiveConfigVersion == desiredVersion {
		if disk.ActiveConfigVersion == desiredVersion && disk.LastKnownGoodVersion == desiredVersion {
			return AttemptNoopActive
		}
		return AttemptBlockUncertain
	}
	if st.LastAttemptedConfigVersion == desiredVersion {
		switch st.LastAttemptStatus {
		case state.AttemptStatusFailed, state.AttemptStatusDryRun:
			return AttemptSkipProcessed
		case "":
			return AttemptProcess
		default:
			return AttemptBlockUncertain
		}
	}
	return AttemptProcess
}
