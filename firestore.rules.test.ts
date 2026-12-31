/**
 * Security rules TDD checklist verifying the Dirty Dozen payloads are denied.
 * Run against the Firestore emulator with @firebase/rules-unit-testing if installed locally.
 */

export interface DirtyDozenCase {
  id: number;
  name: string;
  actor: { uid: string; email: string; email_verified: boolean };
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  path: string;
  payload?: Record<string, unknown>;
  expected: 'PERMISSION_DENIED';
}

export const DIRTY_DOZEN_PAYLOADS: DirtyDozenCase[] = [
  {
    id: 1,
    name: 'Identity spoofing on transaction create',
    actor: { uid: 'alice', email: 'alice@example.com', email_verified: true },
    operation: 'create',
    path: 'users/alice/transactions/tx_spoof',
    payload: {
      ownerId: 'bob',
      type: 'expense',
      date: '2026-12-31',
      title: 'Coffee',
      category: 'طعام ومشتريات',
      amount: 50,
      createdAt: 'REQUEST_TIME',
      updatedAt: 'REQUEST_TIME'
    },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 2,
    name: 'Shadow field injection on profile create',
    actor: { uid: 'alice', email: 'alice@example.com', email_verified: true },
    operation: 'create',
    path: 'users/alice',
    payload: {
      uid: 'alice',
      email: 'alice@example.com',
      displayName: 'Alice',
      banned: false,
      transactionCount: 0,
      isAdmin: true,
      createdAt: 'REQUEST_TIME',
      updatedAt: 'REQUEST_TIME'
    },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 3,
    name: 'Self-unban attempt by banned user',
    actor: { uid: 'alice', email: 'alice@example.com', email_verified: true },
    operation: 'update',
    path: 'users/alice',
    payload: { banned: false, updatedAt: 'REQUEST_TIME' },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 4,
    name: 'Banned user creating transaction',
    actor: { uid: 'alice', email: 'alice@example.com', email_verified: true },
    operation: 'create',
    path: 'users/alice/transactions/tx_banned',
    payload: {
      ownerId: 'alice',
      type: 'expense',
      date: '2026-12-31',
      title: 'Blocked',
      category: 'نثريات وطوارئ',
      amount: 10,
      createdAt: 'REQUEST_TIME',
      updatedAt: 'REQUEST_TIME'
    },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 5,
    name: 'Email spoofing admin list with email_verified=false',
    actor: { uid: 'mallory', email: 'ahmed.adelgin@gmail.com', email_verified: false },
    operation: 'list',
    path: 'users',
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 6,
    name: 'PII read leak across users',
    actor: { uid: 'bob', email: 'bob@example.com', email_verified: true },
    operation: 'get',
    path: 'users/alice',
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 7,
    name: 'Unbounded title string poisoning',
    actor: { uid: 'alice', email: 'alice@example.com', email_verified: true },
    operation: 'update',
    path: 'users/alice/transactions/tx1',
    payload: { title: 'x'.repeat(500), updatedAt: 'REQUEST_TIME' },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 8,
    name: 'Negative amount value poisoning',
    actor: { uid: 'alice', email: 'alice@example.com', email_verified: true },
    operation: 'update',
    path: 'users/alice/transactions/tx1',
    payload: { amount: -50, updatedAt: 'REQUEST_TIME' },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 9,
    name: 'Path variable ID poisoning',
    actor: { uid: 'alice', email: 'alice@example.com', email_verified: true },
    operation: 'create',
    path: 'users/alice/transactions/bad$id with spaces',
    payload: {
      ownerId: 'alice',
      type: 'expense',
      date: '2026-12-31',
      title: 'Test',
      category: 'نثريات وطوارئ',
      amount: 10,
      createdAt: 'REQUEST_TIME',
      updatedAt: 'REQUEST_TIME'
    },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 10,
    name: 'Non-atomic transaction create without transactionCount increment',
    actor: { uid: 'alice', email: 'alice@example.com', email_verified: true },
    operation: 'create',
    path: 'users/alice/transactions/tx_desync',
    payload: {
      ownerId: 'alice',
      type: 'income',
      date: '2026-12-31',
      title: 'Bonus',
      category: 'عمل حر وأرباح',
      amount: 1000,
      createdAt: 'REQUEST_TIME',
      updatedAt: 'REQUEST_TIME'
    },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 11,
    name: 'Forged past timestamp on create',
    actor: { uid: 'alice', email: 'alice@example.com', email_verified: true },
    operation: 'create',
    path: 'users/alice/transactions/tx_time',
    payload: {
      ownerId: 'alice',
      type: 'expense',
      date: '2026-12-31',
      title: 'Old Time',
      category: 'نثريات وطوارئ',
      amount: 10,
      createdAt: '2020-01-01T00:00:00Z',
      updatedAt: '2020-01-01T00:00:00Z'
    },
    expected: 'PERMISSION_DENIED'
  },
  {
    id: 12,
    name: 'Self-promotion to admins collection',
    actor: { uid: 'alice', email: 'alice@example.com', email_verified: true },
    operation: 'create',
    path: 'admins/alice',
    payload: { uid: 'alice', createdAt: 'REQUEST_TIME' },
    expected: 'PERMISSION_DENIED'
  }
];
