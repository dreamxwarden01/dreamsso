import crypto from 'node:crypto';

export interface AuthCode {
  clientId: string;
  trustGeneration?: string;
  redirectUri: string;
  userSub: string;
  sid: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  nonce?: string;
  scope: string;
  amr: string[];
  acr?: string;
  authTime: number;
}


export interface CodeStorage {
  save(key: string, value: string, ttlSeconds: number): Promise<unknown>;
  getdel(key: string): Promise<string | null>;
}

/** The atomic storage operation arbitrates all concurrent consumers. */
export function createCodeStore(storage: CodeStorage,generation?:(id:string)=>string) {
  const key = (value: string) => `code:${value}`;
  return {
    async createCode(data: AuthCode): Promise<string> {
      const code = crypto.randomBytes(32).toString('base64url');
      const record=generation?{...data,trustGeneration:generation(data.clientId)}:data;
      await storage.save(key(code), JSON.stringify(record), 60);
      return code;
    },
    async consumeCode(code: string): Promise<AuthCode | null> {
      const raw = await storage.getdel(key(code));
      if(!raw)return null;
      const record=JSON.parse(raw) as AuthCode;
      if(generation&&(record.trustGeneration??'1')!==generation(record.clientId))return null;
      return record;
    },
  };
}
