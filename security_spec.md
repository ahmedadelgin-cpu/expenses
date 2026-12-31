# Security Specification — Personal Expenses Tracker

## 1. Data Invariants
1. **Master Gate**: Every transaction under `/users/{userId}/transactions/{transactionId}` requires an existing parent `/users/{userId}` document with `banned == false` for owner access.
2. **Identity Isolation (PII)**: `/users/{userId}` contains `email`. Only the document owner (`uid == userId`) or a verified administrator may `get` it; only a verified administrator may `list` `/users`.
3. **Immutable Ownership & Timestamps**: `uid`, `email`, `ownerId`, and `createdAt` can never change after creation; `createdAt` and `updatedAt` must strictly equal `request.time`.
4. **No Self-Privilege Escalation**: Non-admin users cannot set `banned: true/false`, modify `role`/shadow fields, or write to `/admins/{adminId}`.
5. **Email Spoofing Guard**: Admin access checks `request.auth.token.email_verified == true` before evaluating `request.auth.token.email.lower() == 'ahmed.adelgin@gmail.com'` or `/admins/{uid}`.
6. **Atomicity Guarantee**: Owner transaction creation and deletion must atomically update `/users/{userId}.transactionCount` in the same batch (`+1` on create, `-1` on delete).
7. **Strict Validation Blueprints**: Every write validates exact keys (`hasAll` + `hasOnly` on create, `affectedKeys().hasOnly(...)` on update), strict types, positive bounded amounts, enum values, and string `.size()` bounds.

## 2. The "Dirty Dozen" Payloads (All Must Return `PERMISSION_DENIED`)
1. **Identity Spoofing on Transaction Create**: User `alice` creates `/users/alice/transactions/tx1` with `{ ownerId: "bob", ... }`.
2. **Shadow Field Injection on Profile Create**: User `alice` creates `/users/alice` with extra ghost field `isAdmin: true`.
3. **Self-Unban / Ban Bypass**: Banned user `alice` (`banned: true`) updates `/users/alice` with `{ banned: false, updatedAt: SERVER_TIMESTAMP }`.
4. **Banned User Transaction Write**: Banned user `alice` tries to create `/users/alice/transactions/tx2`.
5. **Email Spoofing Admin Access**: Unverified user `{ email: "ahmed.adelgin@gmail.com", email_verified: false }` tries to `list` `/users`.
6. **PII Read Leak**: Regular user `bob` tries to `get` `/users/alice` or `list` `/users`.
7. **Unbounded Title Poisoning**: User `alice` creates/updates a transaction with a 500-char `title` (exceeds `maxLength: 160`).
8. **Invalid Amount Value Poisoning**: User `alice` updates a transaction with `{ amount: -50 }` or `{ amount: "100" }`.
9. **Path Variable ID Poisoning**: User `alice` writes `/users/alice/transactions/bad$id with spaces`.
10. **Non-Atomic Counter Desync**: User `alice` creates a transaction without incrementing `/users/alice.transactionCount` in the same batch.
11. **Forged Timestamp**: User `alice` creates a transaction with a hardcoded past `createdAt` instead of `request.time`.
12. **Admin Escalation Write**: User `alice` tries to create `/admins/alice` directly via client SDK.
