import type pg from 'pg';
import { pool } from '../db.js';
import { config } from '../config.js';
import {applicationTrust} from '../applicationTrust.js';
import {backchannelProtocol} from '../backchannel/protocolPolicy.js';
import {signReceiptV2} from '../backchannel/protocolV2.js';
import {bindEventWireV2} from '../backchannel/eventWireV2.js';
import { clientKeySet } from '../clientKeys.js';
import { kickDrain } from '../events.js';
import { createEventReceiver, type EventClient } from '../backchannel/eventReceiver.js';
import { processIncomingEvents } from '../backchannel/rolesSync.js';
import { withRoleTransaction, ensureRoleSyncState, publishRoleChanges } from '../rbac/roleChanges.js';

// Inbound IDs, catalog effects, authority revisions and notifications share one
// PostgreSQL commit. The shared role lock also serializes the first catalog
// against org-membership and assignment changes; delivery happens after commit.
type RegisteredEventClient = EventClient & Parameters<typeof clientKeySet>[0];
export const eventsRouter = createEventReceiver<RegisteredEventClient>({
  issuer: () => config.issuer,
  loadClient: async clientId => {
    const { rows } = await pool.query<RegisteredEventClient>(
      'SELECT client_id, jwks, jwks_uri, disabled_at FROM oauth_clients WHERE client_id = $1', [clientId]);
    return rows[0] ?? null;
  },
  verification: (client, context) => applicationTrust().clientVerification(client, 'event-envelope', context ?? {operation:'events'}),
  protocol:backchannelProtocol,
  signReceipt:async(request,result,code)=>{const signer=await applicationTrust().signer(request.issuer,'event-receipt');const token=await signReceiptV2(request,{issuer:config.issuer,...signer},result,code);await signer.assertCurrent();return token;},
  process: (clientId, time, events, protocol) => withRoleTransaction(async(db: pg.PoolClient) => {
    if(protocol===2)await bindEventWireV2(db,clientId,events);
    await processIncomingEvents(db,clientId,time,events,{ensureRoleSyncState,publishRoleChanges});
  },pool,protocol===2),
  afterCommit: kickDrain,
});
