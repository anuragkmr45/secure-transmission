import { describe, expect, it } from 'vitest';
import { validateApplicationChangeApproval, validatePolicyChangeApproval } from '../src/routes/registry.js';
import type { ChangeRequest } from '../src/types.js';

const change: ChangeRequest = {
  id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', title: 'Publish ERP', description: 'Approved rollout', resource_type: 'application',
  resource_id: '33333333-3333-4333-8333-333333333333', external_change_id: 'CHG-2026-0001', evidence_sha256: 'a'.repeat(64),
  proposed_change: { expected_version: 4, status: 'published' }, rollback_plan: {}, status: 'approved',
  requested_by: '11111111-1111-4111-8111-111111111111', approved_by: '22222222-2222-4222-8222-222222222222', approval_comment: 'approved',
  implementation_start: '2026-07-13T11:00:00.000Z', implementation_end: '2026-07-13T13:00:00.000Z', version: 3,
  created_at: '2026-07-12T00:00:00.000Z', updated_at: '2026-07-13T10:00:00.000Z',
};

describe('change approval binding', () => {
  it('accepts only the exact normalized patch inside the implementation window', () => {
    expect(() => validateApplicationChangeApproval(change, change.resource_id!, { expected_version: 4, status: 'published' }, new Date('2026-07-13T12:00:00.000Z'))).not.toThrow();
  });

  it('rejects a reused approval for a broader patch or outside its window', () => {
    expect(() => validateApplicationChangeApproval(change, change.resource_id!, { expected_version: 4, status: 'published', vip_address: '10.40.61.99' }, new Date('2026-07-13T12:00:00.000Z'))).toThrow(/exact change/u);
    expect(() => validateApplicationChangeApproval(change, change.resource_id!, { expected_version: 5, status: 'published' }, new Date('2026-07-13T12:00:00.000Z'))).toThrow(/exact change/u);
    expect(() => validateApplicationChangeApproval(change, change.resource_id!, { expected_version: 4, status: 'published' }, new Date('2026-07-13T14:00:00.000Z'))).toThrow(/exact change/u);
  });

  it('rejects self approval', () => {
    expect(() => validateApplicationChangeApproval({ ...change, approved_by: change.requested_by }, change.resource_id!, { expected_version: 4, status: 'published' }, new Date('2026-07-13T12:00:00.000Z'))).toThrow(/exact change/u);
  });

  it('accepts an exact policy patch only when the approval is policy-bound and in-window', () => {
    const policyChange: ChangeRequest = {
      ...change,
      resource_type: 'policy',
      resource_id: '44444444-4444-4444-8444-444444444444',
      proposed_change: { expected_version: 2, enabled: false },
    };
    expect(() => validatePolicyChangeApproval(
      policyChange,
      policyChange.resource_id!,
      { expected_version: 2, enabled: false },
      new Date('2026-07-13T12:00:00.000Z'),
    )).not.toThrow();
  });

  it('rejects policy approvals with the wrong binding, patch, window, or approver', () => {
    const policyId = '44444444-4444-4444-8444-444444444444';
    const policyChange: ChangeRequest = {
      ...change,
      resource_type: 'policy',
      resource_id: policyId,
      proposed_change: { expected_version: 2, enabled: false },
    };
    const now = new Date('2026-07-13T12:00:00.000Z');
    const patch = { expected_version: 2, enabled: false };
    expect(() => validatePolicyChangeApproval({ ...policyChange, resource_type: 'application' }, policyId, patch, now)).toThrow(/exact policy change/u);
    expect(() => validatePolicyChangeApproval({ ...policyChange, resource_id: change.resource_id }, policyId, patch, now)).toThrow(/exact policy change/u);
    expect(() => validatePolicyChangeApproval(policyChange, policyId, { ...patch, priority: 1 }, now)).toThrow(/exact policy change/u);
    expect(() => validatePolicyChangeApproval(policyChange, policyId, { expected_version: 3, enabled: false }, now)).toThrow(/exact policy change/u);
    expect(() => validatePolicyChangeApproval(policyChange, policyId, patch, new Date('2026-07-13T13:00:00.000Z'))).toThrow(/exact policy change/u);
    expect(() => validatePolicyChangeApproval({ ...policyChange, implementation_start: null, implementation_end: null }, policyId, patch, now)).toThrow(/exact policy change/u);
    expect(() => validatePolicyChangeApproval({ ...policyChange, approved_by: policyChange.requested_by }, policyId, patch, now)).toThrow(/exact policy change/u);
    expect(() => validatePolicyChangeApproval({ ...policyChange, evidence_sha256: null }, policyId, patch, now)).toThrow(/exact policy change/u);
  });
});
