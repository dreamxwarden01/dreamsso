import { ActiveTasks } from './lifecycle.js';

type Outcome = 'pending' | 'committed' | 'rolled_back' | 'unknown';
type Cleanup = () => Promise<unknown>;
interface Scope { outcome: Outcome; actions: Cleanup[] }
const scopes = new WeakMap<object, Scope>();
const tasks = new ActiveTasks();

/** Compensation only for mail never admitted by a committed SQL operation. */
export function beginMailReservationScope(connection: object): void {
  scopes.set(connection, { outcome: 'pending', actions: [] });
}

function clean(action: Cleanup): Promise<void> {
  return tasks.track(Promise.resolve().then(action).then(() => {}, () => {
    // Never print the recipient or private reservation handle.
    console.warn('mail_reservation_cleanup_unavailable');
  }));
}

/** Observe the real promise even when an HTTP/SQL caller times out first. */
export function watchMailReservation<T>(connection: object, pending: Promise<T>,
  compensation: (value: T) => Cleanup | null): Promise<T> {
  const scope = scopes.get(connection);
  if (scope) tasks.track(pending.then(async value => {
    const action = compensation(value);
    if (!action) return;
    if (scope.outcome === 'rolled_back') await clean(action);
    else if (scope.outcome === 'pending') scope.actions.push(action);
  }).catch(() => {}));
  return pending;
}

export async function finishMailReservationScope(connection: object, outcome: Exclude<Outcome, 'pending'>): Promise<void> {
  const scope = scopes.get(connection);
  scopes.delete(connection);
  if (!scope) return;
  scope.outcome = outcome;
  const actions = scope.actions.splice(0);
  if (outcome !== 'rolled_back' || !actions.length) return;
  let timer: ReturnType<typeof setTimeout>;
  try {
    // Detach this scope while its caller still owns the connection; the caller
    // then releases it before awaiting us. Actions run in a later microtask,
    // and a slow cleanup must not hold a database connection open.
    await Promise.race([Promise.all(actions.map(clean)), new Promise<void>(resolve => {
      timer = setTimeout(resolve, 3000);
    })]);
  } finally { clearTimeout(timer!); }
}

export const settleMailReservationCleanup = () => tasks.settle();
