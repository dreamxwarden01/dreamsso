import { runKekCommand } from '../ops/kekCommand.js';

try {
  const result=await runKekCommand(process.argv.slice(2));
  console.log(JSON.stringify(result));
} catch {
  // Even a lost commit response is inconclusive. Recovery must inspect
  // the durable operation ID, and must never infer rollback from this exit.
  console.log(JSON.stringify({phase:'stopped',reason:'maintenance_not_confirmed'}));
  process.exitCode=1;
}
