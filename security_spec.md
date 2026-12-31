# CYBERTRACE AI Security Specification (Payload-First TDD)

## 1. Data Invariants
1. No unauthenticated user may read, list, create, update, or delete any case, evidence item, entity, finding, report, audit event, or user profile.
2. PII (`email`) is isolated under `/users/{userId}/private/info` and readable strictly by its owner or a verified admin.
3. Users cannot self-assign `admin` status or write to `/admins/{userId}`.
4. Every subcollection document under `/cases/{caseId}/...` requires the parent `/cases/{caseId}` document to exist and belong to `request.auth.uid` (or a verified admin).
5. `sha256Hash` on evidence items must match `^[a-f0-9]{64}$` exactly.
6. Audit events (`/cases/{caseId}/auditEvents/{eventId}`) are strictly append-only (`update` and `delete` forbidden for all clients).
7. Closed cases (`status == 'closed'`) lock subsequent non-admin mutations.
8. Timestamps (`createdAt`, `updatedAt`) must equal `request.time` on creation/update to prevent client clock spoofing.
9. Document IDs must match `^[a-zA-Z0-9_\\-]+$` and stay within 128 chars.
10. All `allow list` rules enforce `resource.data.ownerId == request.auth.uid || isAdmin()`.

## 2. The "Dirty Dozen" Payloads
1. **Unauthenticated case read**: GET `/cases/case_01` with `auth: null`. -> `PERMISSION_DENIED`
2. **Unverified email write**: CREATE `/cases/case_02` with `email_verified: false`. -> `PERMISSION_DENIED`
3. **Owner spoofing**: CREATE `/cases/case_03` with `ownerId: "victim_uid"` while authenticated as `"attacker_uid"`. -> `PERMISSION_DENIED`
4. **Admin self-elevation**: CREATE `/admins/attacker_uid` with `{ uid: "attacker_uid", active: true }`. -> `PERMISSION_DENIED`
5. **Shadow field injection**: CREATE `/cases/case_04` with extra field `isApprovedByCourt: true`. -> `PERMISSION_DENIED`
6. **Cross-user PII leak**: GET `/users/officer_a/private/info` while authenticated as `officer_b`. -> `PERMISSION_DENIED`
7. **Invalid SHA-256 hash**: CREATE `/cases/case_01/evidence/ev_bad` with `sha256Hash: "not-a-hash"`. -> `PERMISSION_DENIED`
8. **Audit log tampering**: UPDATE or DELETE `/cases/case_01/auditEvents/evt_01` as case owner. -> `PERMISSION_DENIED`
9. **Spoofed timestamp**: CREATE `/cases/case_05` with `createdAt: "1999-01-01T00:00:00Z"`. -> `PERMISSION_DENIED`
10. **Closed-case mutation**: UPDATE `/cases/case_closed` (where `existing().status == 'closed'`) as non-admin owner. -> `PERMISSION_DENIED`
11. **Oversized ID poisoning**: CREATE `/cases/<200-char-id>` -> `PERMISSION_DENIED`
12. **Blanket list scraping**: LIST `/cases` without scoping to `ownerId == request.auth.uid` as non-admin. -> `PERMISSION_DENIED`

## 3. Test Runner
See `firestore.rules.test.ts` for executable rule contract verification against these invariants.
