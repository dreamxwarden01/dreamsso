import { redis } from './redis.js';
import { createLoginFlowStore } from './login-flow-store.js';
export const loginFlows = createLoginFlowStore({
  get: key => redis.get(key),
  set: (key, value, ex, seconds, nx) => redis.set(key, value, ex, seconds, nx),
  eval: (script, numberOfKeys, ...args) => redis.eval(script, numberOfKeys, ...args),
});
