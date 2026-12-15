import {beforeEach, describe, expect, it} from 'vitest';

import {factories} from '../../../../test/helpers';
import {authenticateSmtpKey, checkSmtpSender, checkSmtpUsername, SmtpAuthError} from '../auth.js';

async function refusal(promise: Promise<unknown>): Promise<SmtpAuthError> {
  try {
    await promise;
  } catch (error) {
    return error as SmtpAuthError;
  }
  throw new Error('expected a refusal');
}

describe('SMTP key checks', () => {
  let projectId: string;
  let legacySecret: string;

  beforeEach(async () => {
    const project = await factories.createProject();
    projectId = project.id;
    legacySecret = project.secret;
  });

  it('accepts a migrated legacy key', async () => {
    const key = await authenticateSmtpKey(legacySecret);
    expect(key).toMatchObject({projectId, key: legacySecret, domainIds: null});
  });

  it('accepts a new key with emails: write', async () => {
    const apiKey = await factories.createApiKey({projectId, fullAccess: false, permissions: {emails: 'write'}});
    const key = await authenticateSmtpKey(apiKey.key);
    expect(key.apiKeyId).toBe(apiKey.id);
  });

  it('refuses a key without emails: write with 535', async () => {
    const apiKey = await factories.createApiKey({projectId, fullAccess: false, permissions: {emails: 'read', contacts: 'write'}});
    const error = await refusal(authenticateSmtpKey(apiKey.key));
    expect(error.responseCode).toBe(535);
    expect(error.message).toContain('emails: write');
  });

  it('refuses revoked, expired, unknown and malformed keys with 535', async () => {
    const revoked = await factories.createApiKey({projectId, revokedAt: new Date()});
    const expired = await factories.createApiKey({projectId, expiresAt: new Date(Date.now() - 1000)});

    for (const password of [revoked.key, expired.key, 'sk_unknown', 'pk_public', 'sk_plunk_' + 'x'.repeat(49)]) {
      expect((await refusal(authenticateSmtpKey(password))).responseCode).toBe(535);
    }
  });

  it('refuses a sender outside the key\'s domain limit with 550', async () => {
    const allowed = await factories.createDomain({projectId, domain: 'allowed.com', verified: true});
    await factories.createDomain({projectId, domain: 'other.com', verified: true});
    const apiKey = await factories.createApiKey({projectId, domainIds: [allowed.id]});
    const key = await authenticateSmtpKey(apiKey.key);

    await expect(checkSmtpSender(key, 'hi@allowed.com')).resolves.toBeUndefined();
    expect((await refusal(checkSmtpSender(key, 'hi@other.com'))).responseCode).toBe(550);
    expect((await refusal(checkSmtpSender(key, 'hi@unknown.com'))).responseCode).toBe(550);
  });

  it('only accepts verified domains of the key\'s own project', async () => {
    const elsewhere = await factories.createProject();
    await factories.createDomain({projectId: elsewhere.id, domain: 'theirs.com', verified: true});
    const key = await authenticateSmtpKey(legacySecret);

    expect((await refusal(checkSmtpSender(key, 'hi@theirs.com'))).responseCode).toBe(550);
  });
});

/**
 * Some apps only take username, password, port and server, and send the username as the From address.
 * So besides `plunk`, the username may be an address the key is allowed to send from.
 */
describe('SMTP username', () => {
  let projectId: string;

  beforeEach(async () => {
    projectId = (await factories.createProject()).id;
    await factories.createDomain({projectId, domain: 'mail.example.com', verified: true});
    await factories.createDomain({projectId, domain: 'pending.example.com', verified: false});
  });

  it('accepts plunk, in any case', async () => {
    const apiKey = await factories.createApiKey({projectId});
    const key = await authenticateSmtpKey(apiKey.key);

    await expect(checkSmtpUsername(key, 'plunk')).resolves.toBeUndefined();
    await expect(checkSmtpUsername(key, 'PLUNK')).resolves.toBeUndefined();
  });

  it('accepts an address at a verified domain of the project, in any case', async () => {
    const apiKey = await factories.createApiKey({projectId});
    const key = await authenticateSmtpKey(apiKey.key);

    await expect(checkSmtpUsername(key, 'orders@mail.example.com')).resolves.toBeUndefined();
    await expect(checkSmtpUsername(key, 'Orders@Mail.Example.COM')).resolves.toBeUndefined();
  });

  it('refuses unverified, foreign, malformed and other usernames with 535', async () => {
    const elsewhere = await factories.createProject();
    await factories.createDomain({projectId: elsewhere.id, domain: 'theirs.example.com', verified: true});
    const apiKey = await factories.createApiKey({projectId});
    const key = await authenticateSmtpKey(apiKey.key);

    for (const username of [
      'orders@pending.example.com',
      'orders@theirs.example.com',
      'admin',
      '',
      undefined,
      'orders@',
      '@mail.example.com',
      'a@b@mail.example.com',
    ]) {
      const error = await refusal(checkSmtpUsername(key, username));
      expect(error.responseCode).toBe(535);
      expect(error.message).toBe('Invalid username');
    }
  });

  it("refuses an address outside the key's domain limit with 535", async () => {
    const allowed = await factories.createDomain({projectId, domain: 'allowed.example.com', verified: true});
    const apiKey = await factories.createApiKey({projectId, domainIds: [allowed.id]});
    const key = await authenticateSmtpKey(apiKey.key);

    await expect(checkSmtpUsername(key, 'orders@allowed.example.com')).resolves.toBeUndefined();
    expect((await refusal(checkSmtpUsername(key, 'orders@mail.example.com'))).responseCode).toBe(535);
  });
});
