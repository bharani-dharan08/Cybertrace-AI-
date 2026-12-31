import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Static security contract verification for firestore.rules covering the
 * "Dirty Dozen" adversarial invariants defined in security_spec.md.
 * (Emulator runtime execution is documented in README.md when firebase-tools is installed.)
 */
const rulesPath = path.resolve(process.cwd(), 'DRAFT_firestore.rules');
const rulesContent = fs.readFileSync(rulesPath, 'utf8');

test('rules start with rules_version 2 and default-deny safety net', () => {
  assert.match(rulesContent, /rules_version\s*=\s*'2';/);
  assert.match(rulesContent, /match\s*\/\{document=\*\*\}\s*\{\s*allow read, write: if false;/);
});

test('rules enforce verified email and admin escape hatch', () => {
  assert.match(rulesContent, /request\.auth\.token\.email_verified\s*==\s*true/);
  assert.match(rulesContent, /function isAdmin\(\)/);
  assert.match(rulesContent, /allow list, create, update, delete: if false;/);
});

test('rules isolate PII under users/{userId}/private', () => {
  assert.match(rulesContent, /match \/private\/\{docId\}/);
  assert.match(rulesContent, /isOwner\(userId\)\s*\|\|\s*isAdmin\(\)/);
});

test('rules enforce SHA-256 regex, strict IDs, and immutable auditEvents', () => {
  assert.match(rulesContent, /\^\[a-f0-9\]\{64\}\$/);
  assert.match(rulesContent, /function isValidId\(id\)/);
  assert.match(rulesContent, /match \/auditEvents\/\{eventId\}[\s\S]*allow update, delete: if false;/);
});

test('rules guard against owner spoofing, closed-case writes, and un-scoped lists', () => {
  assert.match(rulesContent, /incoming\(\)\.ownerId == request\.auth\.uid/);
  assert.match(rulesContent, /existing\(\)\.status != 'closed'/);
  assert.match(rulesContent, /allow list: if isVerifiedUser\(\) && \(resource\.data\.ownerId == request\.auth\.uid \|\| isAdmin\(\)\);/);
  assert.doesNotMatch(rulesContent, /allow list: if isSignedIn\(\);/);
  assert.doesNotMatch(rulesContent, /allow read: if isSignedIn\(\);/);
});

test('rules scope copilotMessages to case owner, enforce schema, and forbid updates', () => {
  assert.match(rulesContent, /function isValidCopilotMessage\(data\)/);
  assert.match(rulesContent, /match \/copilotMessages\/\{messageId\}[\s\S]*isCaseOwner\(caseId\)[\s\S]*isCaseOpenForOwner\(caseId\)[\s\S]*allow update: if false;/);
});
