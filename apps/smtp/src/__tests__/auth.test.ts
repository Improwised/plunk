import {beforeEach, describe, expect, it} from 'vitest';
import {authenticate} from '../auth';
import {factories, getPrismaClient} from '../../../../test/helpers';

/**
 * Some apps only take username, password, port and server, and send the username as the From address.
 * So besides `plunk`, the SMTP login accepts an address at a domain verified for the key's project.
 */
describe('SMTP authenticate', () => {
  const prisma = getPrismaClient();
  let secret: string;
  let projectId: string;

  beforeEach(async () => {
    const {project} = await factories.createUserWithProject();
    secret = project.secret;
    projectId = project.id;
    await factories.createDomain({projectId, domain: 'mail.example.com', verified: true});
    await factories.createDomain({projectId, domain: 'pending.example.com', verified: false});
  });

  it('accepts plunk as the username, in any case', async () => {
    expect(await authenticate(prisma, 'plunk', secret)).toEqual({secret});
    expect(await authenticate(prisma, 'PLUNK', secret)).toEqual({secret});
  });

  it('accepts an address at a verified domain of the project', async () => {
    expect(await authenticate(prisma, 'orders@mail.example.com', secret)).toEqual({secret});
    expect(await authenticate(prisma, 'Orders@Mail.Example.COM', secret)).toEqual({secret});
  });

  it('refuses an address at an unverified domain', async () => {
    expect(await authenticate(prisma, 'orders@pending.example.com', secret)).toEqual({error: 'Invalid username'});
  });

  it("refuses an address at another project's domain", async () => {
    const {project: other} = await factories.createUserWithProject();
    await factories.createDomain({projectId: other.id, domain: 'other.example.com', verified: true});

    expect(await authenticate(prisma, 'orders@other.example.com', secret)).toEqual({error: 'Invalid username'});
  });

  it('refuses other usernames and malformed addresses', async () => {
    for (const username of ['admin', '', 'orders@', '@mail.example.com', 'a@b@mail.example.com', undefined]) {
      expect(await authenticate(prisma, username, secret)).toEqual({error: 'Invalid username'});
    }
  });

  it('refuses a wrong or missing key, also with an address', async () => {
    expect(await authenticate(prisma, 'plunk', 'sk_wrong')).toEqual({error: 'Invalid API key'});
    expect(await authenticate(prisma, 'orders@mail.example.com', 'sk_wrong')).toEqual({error: 'Invalid API key'});
    expect(await authenticate(prisma, 'plunk', '')).toEqual({error: 'Invalid API key'});
  });
});
