package auth

import (
	"context"
	"testing"
	"time"

	"github.com/theopenlane/utils/ulids"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

func TestImpersonationContext(t *testing.T) {
	tests := []struct {
		name string
		ctx  *ImpersonationContext
		want bool
	}{
		{
			name: "not expired",
			ctx: &ImpersonationContext{
				ExpiresAt: time.Now().Add(time.Hour),
			},
			want: false,
		},
		{
			name: "expired",
			ctx: &ImpersonationContext{
				ExpiresAt: time.Now().Add(-time.Hour),
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Check(t, is.Equal(tt.ctx.IsExpired(), tt.want))
		})
	}
}

func TestCallerFromContextWithImpersonation(t *testing.T) {
	tests := []struct {
		name     string
		setupCtx func() context.Context
		wantUser *Caller
		wantOk   bool
	}{
		{
			name: "caller in context",
			setupCtx: func() context.Context {
				ctx := context.Background()
				caller := &Caller{
					SubjectID:    "target123",
					SubjectEmail: "target@example.com",
					Impersonation: &ImpersonationContext{
						Type: SupportImpersonation,
					},
				}

				return WithCaller(ctx, caller)
			},
			wantUser: &Caller{
				SubjectID:    "target123",
				SubjectEmail: "target@example.com",
			},
			wantOk: true,
		},
		{
			name:     "no caller in context",
			setupCtx: context.Background,
			wantUser: nil,
			wantOk:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := tt.setupCtx()
			user, ok := CallerFromContext(ctx)
			assert.Check(t, is.Equal(ok, tt.wantOk))

			if tt.wantOk {
				assert.Check(t, is.Equal(user.SubjectID, tt.wantUser.SubjectID))
				assert.Check(t, is.Equal(user.SubjectEmail, tt.wantUser.SubjectEmail))
			}
		})
	}
}

func TestImpersonationAuditLog(t *testing.T) {
	sessionID := ulids.New().String()
	now := time.Now()

	auditLog := &ImpersonationAuditLog{
		SessionID:         sessionID,
		Type:              SupportImpersonation,
		ImpersonatorID:    "support123",
		ImpersonatorEmail: "support@example.com",
		TargetUserID:      "user123",
		TargetUserEmail:   "user@example.com",
		Action:            "start",
		Reason:            "debugging user issue",
		Timestamp:         now,
		IPAddress:         "192.168.1.1",
		UserAgent:         "Mozilla/5.0",
		OrganizationID:    "org123",
		AdditionalData: map[string]any{
			"ticket_id": "TICKET-123",
		},
	}

	assert.Check(t, is.DeepEqual(auditLog, &ImpersonationAuditLog{
		SessionID:         sessionID,
		Type:              SupportImpersonation,
		ImpersonatorID:    "support123",
		ImpersonatorEmail: "support@example.com",
		TargetUserID:      "user123",
		TargetUserEmail:   "user@example.com",
		Action:            "start",
		Reason:            "debugging user issue",
		Timestamp:         now,
		IPAddress:         "192.168.1.1",
		UserAgent:         "Mozilla/5.0",
		OrganizationID:    "org123",
		AdditionalData:    map[string]any{"ticket_id": "TICKET-123"},
	}))
}
