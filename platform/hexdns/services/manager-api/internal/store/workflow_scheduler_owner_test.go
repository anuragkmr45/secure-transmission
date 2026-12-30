package store

import (
	"testing"
	"time"
)

func TestWorkflowScheduleFinishAvailableAtKeepsTerminalDurableValue(t *testing.T) {
	currentAvailableAt := time.Date(2026, 7, 31, 8, 30, 0, 0, time.UTC)
	retryAvailableAt := currentAvailableAt.Add(30 * time.Second)

	tests := []struct {
		name   string
		status WorkflowScheduleJobStatus
		finish WorkflowScheduleFinish
		want   time.Time
	}{
		{
			name:   "completed",
			status: WorkflowScheduleJobCompleted,
			finish: WorkflowScheduleFinish{Status: WorkflowScheduleJobCompleted},
			want:   currentAvailableAt,
		},
		{
			name:   "retry",
			status: WorkflowScheduleJobRetry,
			finish: WorkflowScheduleFinish{
				Status:      WorkflowScheduleJobRetry,
				AvailableAt: retryAvailableAt,
			},
			want: retryAvailableAt,
		},
		{
			name:   "retry promoted to dead",
			status: WorkflowScheduleJobDead,
			finish: WorkflowScheduleFinish{
				Status:      WorkflowScheduleJobRetry,
				AvailableAt: retryAvailableAt,
			},
			want: currentAvailableAt,
		},
		{
			name:   "dead",
			status: WorkflowScheduleJobDead,
			finish: WorkflowScheduleFinish{
				Status:    WorkflowScheduleJobDead,
				ErrorCode: "SCHEDULER_MAX_ATTEMPTS",
			},
			want: currentAvailableAt,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := workflowScheduleFinishAvailableAt(tt.status, currentAvailableAt, tt.finish)
			if !got.Equal(tt.want) {
				t.Fatalf("availableAt=%s, want %s", got.Format(time.RFC3339Nano), tt.want.Format(time.RFC3339Nano))
			}
		})
	}
}
