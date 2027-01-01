import { Router, raw, type Request, type Response } from 'express';
import { pool } from '../db.js';
import { editProfile } from '../profileWrites.js';
import { requireScope, type AuthedRequest } from '../resourceAuth.js';
import { requirePerm } from '../rbac/index.js';
import { assertedClient } from '../oidc/clientAssertion.js';
import { kickDrain } from '../events.js';
import {
  processAndStoreAvatar, readAvatar, deleteAvatarFile, MAX_AVATAR_BYTES,
} from '../avatars.js';

// Profile pictures.
//   POST   /account/avatar   raw image bytes -> processed, stored, identities.avatar updated
//   DELETE /account/avatar   remove the picture
//   GET    /avatar/:file     capability URL (the random suffix IS the secret) —
//                            used by the SSO's own pages (KMSI/step-up chips),
//                            where no session exists yet mid-login
//   POST   /internal/avatar  S2S fetch for app backends (client assertion) —
//                            apps cache the file locally and serve it to their
//                            clients session-gated
export const avatarRouter = Router();
const scoped = requireScope('profile');

// Both removal paths and uploads read the previous file under the identity
// lock. Never delete the old file until its replacement and outbox commit.
export async function replaceAvatar(sub: string, file: string | null): Promise<boolean> {
  const result = await editProfile(sub, async (db, previous) => {
    if (previous.avatar !== file) await db.query('UPDATE identities SET avatar=$2 WHERE sub=$1', [sub,file]);
    return previous;
  });
  if (!result) return false;
  if (result.avatar !== file) {
    kickDrain();
    await deleteAvatarFile(result.avatar);
  }
  return true;
}

avatarRouter.post(
  '/account/avatar',
  raw({ type: ['image/png', 'image/jpeg', 'image/webp'], limit: MAX_AVATAR_BYTES }),
  scoped,
  requirePerm('profile.picture.set'),
  async (req: AuthedRequest, res: Response) => {
    const sub = req.auth!.sub;
    if (!Buffer.isBuffer(req.body) || req.body.length === 0) {
      return res.status(422).json({ error: 'unprocessable_image' });
    }
    const r = await processAndStoreAvatar(sub, req.body);
    if ('error' in r) return res.status(422).json({ error: r.error });

    try {
      if (!await replaceAvatar(sub,r.file)) {
        await deleteAvatarFile(r.file);
        return res.status(404).json({ error: 'not_found' });
      }
    } catch (error) {
      // A lost commit acknowledgement is ambiguous. Only discard the new
      // image once a fresh database read confirms it is not referenced.
      await pool.query('SELECT avatar FROM identities WHERE sub=$1 FOR UPDATE',[sub])
        .then(({rows}) => rows[0]?.avatar === r.file ? undefined : deleteAvatarFile(r.file))
        .catch(() => {});
      throw error;
    }
    res.json({ avatar: r.file, size: r.size });
  },
);

avatarRouter.delete('/account/avatar', scoped, requirePerm('profile.picture.set'), async (req: AuthedRequest, res: Response) => {
  const sub = req.auth!.sub;
  if (!await replaceAvatar(sub,null)) return res.status(404).json({ error: 'not_found' });
  res.status(204).end();
});

avatarRouter.get('/avatar/:file', async (req: Request, res: Response) => {
  const buf = await readAvatar(String(req.params.file));
  if (!buf) return res.status(404).json({ error: 'not_found' });
  // The name changes with the content, so a year of immutable is safe; private
  // keeps shared caches out of it.
  res.setHeader('Cache-Control', 'private, max-age=31536000, immutable');
  res.type('image/webp').send(buf);
});

avatarRouter.post('/internal/avatar', async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  if (!(await assertedClient(body, { method: req.method, path: req.path }))) return res.status(401).json({ error: 'invalid_client' });
  const buf = await readAvatar(String(body.file ?? ''));
  if (!buf) return res.status(404).json({ error: 'not_found' });
  res.setHeader('Cache-Control', 'no-store'); // apps persist it themselves
  res.type('image/webp').send(buf);
});
