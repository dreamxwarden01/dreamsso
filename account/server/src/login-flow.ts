import { redis } from './redis.js';
import { createLoginFlowStore } from './login-flow-store.js';
import { createAdmittedFlowCreator } from './flow-admission.js';
const store = createLoginFlowStore({
  get: key => redis.get(key),
  set: (key, value, ex, seconds, nx) => redis.set(key, value, ex, seconds, nx),
  eval: (script, numberOfKeys, ...args) => redis.eval(script, numberOfKeys, ...args),
});
export const loginFlows = {...store,create:createAdmittedFlowCreator(store.create.bind(store))};
