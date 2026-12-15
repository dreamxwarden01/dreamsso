import { PqcValidationError } from './errors.js';
import type { PqRuntime } from './runtime.js';

type Runtime = Pick<PqRuntime, 'peerIds' | 'awaitingActivation' | 'activatePending' | 'operatorRequired'>;
type Job = { due: number; failures: number };
const MAX_PROBES = 4;

/** Registration and proof records are durable. Only retry hints live here.
 * The worker starts after listener admission, independently of key rotation.
 * No activation timer is kept while the roster is fully provisioned. */
export function createActivationScheduler(runtime: Runtime, wake: () => void,
  now = () => performance.now()) {
  const jobs = new Map<string, Job>();
  const running = new Map<string, Promise<void>>();
  let timer: NodeJS.Timeout | undefined;
  let started = false, stopping = false;

  function schedule() {
    if (timer) clearTimeout(timer);
    timer = undefined;
    // Storage faults are process-latched. Only a newly admitted process can
    // resume, and it seeds the queue again from durable peer records.
    if (!started || stopping || running.size >= MAX_PROBES || runtime.operatorRequired()) return;
    let next = Infinity;
    for (const [id, job] of jobs) if (!running.has(id)) next = Math.min(next, job.due);
    if (next !== Infinity) {
      timer = setTimeout(dispatch, Math.max(0, Math.ceil(next - now())));
      timer.unref();
    }
  }

  function dispatch() {
    timer = undefined;
    if (stopping || runtime.operatorRequired()) return;
    for (const [id, job] of jobs) {
      if (running.size >= MAX_PROBES) break;
      if (running.has(id) || job.due > now()) continue;
      const task = probe(id, job).finally(() => {
        running.delete(id);
        schedule();
      });
      running.set(id, task);
    }
    // Timer delivery can precede the monotonic deadline. Re-arm even when
    // no job started, or a waiting destination could remain excluded forever.
    schedule();
  }

  async function probe(id: string, job: Job) {
    try {
      await runtime.activatePending(id);
      if (jobs.get(id) !== job || stopping) return;
      if (!runtime.awaitingActivation(id)) {
        jobs.delete(id);
        wake();
        return;
      }
    } catch {
      // Never log remote payloads or include readiness failures in event retries.
      if (jobs.get(id) !== job || stopping || runtime.operatorRequired()) return;
    }
    const delay = Math.min(60_000, 5000 * 2 ** Math.min(job.failures++, 4));
    job.due = now() + delay;
    // A slow, repeatedly failing peer must yield to older queued work.
    jobs.delete(id);
    jobs.set(id, job);
    if (job.failures === 1 || job.failures % 60 === 0)
      console.warn('directory activation pending', id, 'retry in', delay / 1000, 'seconds');
  }

  function request(id: string, newRegistration = false) {
    if (stopping) return;
    // Only a new committed binding or enable supersedes an old attempt.
    // A late result holds the previous Job object and cannot delay this one.
    if (newRegistration || !jobs.has(id)) jobs.set(id, { due: now(), failures: 0 });
    schedule();
  }

  function quiesce() {
    stopping = true;
    if (timer) clearTimeout(timer);
    timer = undefined;
  }

  return {
    start() {
      if (started || stopping) return;
      for (const id of runtime.peerIds()) if (runtime.awaitingActivation(id)) request(id);
      started = true;
      schedule();
    },
    request,
    activated(id: string) {
      jobs.delete(id);
      if (!stopping) wake();
    },
    // Exclude waiting destinations before applying the SQL page limit.
    excluded: () => [...jobs.keys()],
    awaitingActivation(id: string) {
      if (!runtime.awaitingActivation(id)) return false;
      request(id);
      return true;
    },
    deferPendingActivation(id: string, error: unknown) {
      if (!(error instanceof PqcValidationError) || error.code !== 'managed_activation_pending') return false;
      request(id);
      return true;
    },
    quiesce,
    async settle() { quiesce(); await Promise.allSettled(running.values()); },
  };
}

export type ActivationGate = Pick<ReturnType<typeof createActivationScheduler>,
  'excluded' | 'awaitingActivation' | 'deferPendingActivation'>;
