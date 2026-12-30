package reconcile

import (
	"testing"

	"hexdns.local/agent/internal/state"
)

func TestDecideAttemptPreventsDuplicateOrUncertainApply(t *testing.T) {
	tests := []struct {
		name    string
		st      state.State
		desired string
		disk    DiskState
		want    AttemptDecision
	}{
		{
			name:    "active version is a noop",
			st:      state.State{ActiveConfigVersion: "v2"},
			desired: "v2",
			disk:    DiskState{ActiveConfigVersion: "v2", LastKnownGoodVersion: "v2"},
			want:    AttemptNoopActive,
		},
		{
			name:    "state and disk active mismatch blocks apply",
			st:      state.State{ActiveConfigVersion: "v2"},
			desired: "v2",
			disk:    DiskState{ActiveConfigVersion: "v1", LastKnownGoodVersion: "v1"},
			want:    AttemptBlockUncertain,
		},
		{
			name:    "missing disk state blocks an apparent active version",
			st:      state.State{ActiveConfigVersion: "v2", LastKnownGoodVersion: "v2"},
			desired: "v2",
			want:    AttemptBlockUncertain,
		},
		{
			name: "failed version requires a new immutable version",
			st: state.State{
				LastAttemptedConfigVersion: "v2",
				LastAttemptStatus:          state.AttemptStatusFailed,
			},
			desired: "v2",
			want:    AttemptSkipProcessed,
		},
		{
			name: "dry run is not repeated every interval",
			st: state.State{
				LastAttemptedConfigVersion: "v2",
				LastAttemptStatus:          state.AttemptStatusDryRun,
			},
			desired: "v2",
			want:    AttemptSkipProcessed,
		},
		{
			name: "success without active state blocks as uncertain",
			st: state.State{
				LastAttemptedConfigVersion: "v2",
				LastAttemptStatus:          state.AttemptStatusSucceeded,
			},
			desired: "v2",
			want:    AttemptBlockUncertain,
		},
		{
			name: "unknown prior status blocks as uncertain",
			st: state.State{
				LastAttemptedConfigVersion: "v2",
				LastAttemptStatus:          "invented",
			},
			desired: "v2",
			want:    AttemptBlockUncertain,
		},
		{
			name: "crash after verified LKG can recover without apply",
			st: state.State{
				PendingConfigVersion: "v2",
				PendingApplyPhase:    state.ApplyPhaseApplying,
			},
			desired: "v2",
			disk:    DiskState{ActiveConfigVersion: "v2", LastKnownGoodVersion: "v2"},
			want:    AttemptRecoverComplete,
		},
		{
			name: "crash with unverified active content blocks duplicate",
			st: state.State{
				PendingConfigVersion: "v2",
				PendingApplyPhase:    state.ApplyPhaseApplying,
			},
			desired: "v2",
			disk:    DiskState{ActiveConfigVersion: "v2", LastKnownGoodVersion: "v1"},
			want:    AttemptBlockUncertain,
		},
		{
			name: "unresolved older version blocks a newer apply",
			st: state.State{
				PendingConfigVersion: "v1",
				PendingApplyPhase:    state.ApplyPhaseApplying,
			},
			desired: "v2",
			disk:    DiskState{ActiveConfigVersion: "v1", LastKnownGoodVersion: "v1"},
			want:    AttemptBlockUncertain,
		},
		{
			name:    "new version may process",
			st:      state.State{ActiveConfigVersion: "v1", LastKnownGoodVersion: "v1"},
			desired: "v2",
			disk:    DiskState{ActiveConfigVersion: "v1", LastKnownGoodVersion: "v1"},
			want:    AttemptProcess,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := DecideAttempt(test.st, test.desired, test.disk); got != test.want {
				t.Fatalf("DecideAttempt = %q, want %q", got, test.want)
			}
		})
	}
}

func TestDecideAttemptRejectsEmptyDesiredVersion(t *testing.T) {
	if got := DecideAttempt(state.State{}, "", DiskState{}); got != AttemptNoopEmpty {
		t.Fatalf("DecideAttempt = %q, want %q", got, AttemptNoopEmpty)
	}
}
