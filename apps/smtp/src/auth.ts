import type {PrismaClient} from '@plunk/db';

export type AuthResult = {secret: string} | {error: string};

/**
 * Checks an SMTP login. The password is the project's secret key. The username is `plunk`, or an address at a
 * domain verified for that project: some apps only take username, password, port and server, and send the
 * username as the From address.
 */
export async function authenticate(
  db: PrismaClient,
  username: string | null | undefined,
  password: string | null | undefined,
): Promise<AuthResult> {
  const name = (username ?? '').toLowerCase();
  const parts = name.split('@');
  const domain = parts.length === 2 && parts[0] && parts[1] ? parts[1] : null;

  if (name !== 'plunk' && !domain) {
    return {error: 'Invalid username'};
  }

  if (!password) {
    return {error: 'Invalid API key'};
  }

  const project = await db.project.findUnique({where: {secret: password}, select: {id: true, secret: true}});

  if (!project) {
    return {error: 'Invalid API key'};
  }

  if (domain) {
    const verified = await db.domain.findFirst({where: {projectId: project.id, domain, verified: true}});

    if (!verified) {
      return {error: 'Invalid username'};
    }
  }

  return {secret: project.secret};
}
